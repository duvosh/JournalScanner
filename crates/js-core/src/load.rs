//! Taramaların bilgisayara bindirdiği yük tek yerden sınırlanır. "Tümünü tara" on taramayı birlikte açar; her biri
//! kendi iş parçacıklarını kurduğu için sınır olmadan işlemci ve bellek tükenir, Windows takas dosyasına düşer ve
//! bütün bilgisayar donar. Buradaki sınır hiçbir dosyayı ATLATMAZ, yalnızca sıraya sokar.

use crate::util::cpu_count;
use std::cell::{Cell, OnceCell};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, MutexGuard};
use std::time::Duration;

const MB: u64 = 1 << 20;

/// Süren analizlerin (adedi, tahmini belleği).
static ACTIVE: Mutex<(usize, u64)> = Mutex::new((0, 0));
static FREED: Condvar = Condvar::new();
static MAX_ACTIVE: LazyLock<usize> = LazyLock::new(|| max_for(cpu_count() as usize));
static TOTAL: LazyLock<u64> = LazyLock::new(|| crate::disk::mem_status().0);

thread_local! {
    static DEPTH: Cell<u32> = const { Cell::new(0) };
    static LOWERED: Cell<bool> = const { Cell::new(false) };
    static BUSY_HERE: OnceCell<Busy> = const { OnceCell::new() };
    static LOW_IO: Cell<bool> = const { Cell::new(false) };
}

/// Şu an tarama yapan iş parçacığı sayısı (dosya tarayıcısının kendi işçileri sayılmaz).
static BUSY: AtomicUsize = AtomicUsize::new(0);

/// İş parçacığı bitince sayaçtan düşer.
struct Busy;

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Düşük disk önceliği yalnızca sistem diski HDD ise kullanılır: orada paralel okuma bilgisayarı kilitler. SSD'de
/// Windows düşük öncelikli okumayı sürekli bekletiyor ve bütün taramalar sürünüyordu.
#[cfg(windows)]
static SLOW_DISK: LazyLock<bool> = LazyLock::new(|| {
    let c = std::env::var("SystemDrive")
        .ok()
        .and_then(|d| d.chars().next())
        .unwrap_or('C');
    crate::disk::is_hdd(c)
});

fn lower() {
    #[cfg(windows)]
    {
        js_native::winutil::background_thread();
        if *SLOW_DISK {
            js_native::winutil::io_priority(true);
            LOW_IO.set(true);
        }
    }
}

/// Tarama iş parçacıkları (ve tarama giriş noktaları) bunu bir kez çağırır; arayüz iş parçacığından çağrılmaz.
pub fn background() {
    if !LOWERED.replace(true) {
        lower();
        BUSY_HERE.with(|b| {
            b.get_or_init(|| {
                BUSY.fetch_add(1, Ordering::Relaxed);
                Busy
            });
        });
    }
}

/// Dosya tarayıcısının işçileri her dosyadan önce çağırır. HDD'de disk önceliği yalnızca başka taramalar sürerken
/// düşüktür.
pub fn file_worker() {
    if !LOWERED.replace(true) {
        lower();
    }
    #[cfg(windows)]
    if *SLOW_DISK {
        let low = BUSY.load(Ordering::Relaxed) > 0;
        if LOW_IO.replace(low) != low {
            js_native::winutil::io_priority(low);
        }
    }
}

fn max_for(cores: usize) -> usize {
    (cores * 2 / 3).clamp(1, 8)
}

/// Süren analizlerin toplam tahmini belleği (`held`) için sınır. Boş bellek 2 GB'ın altındaysa 200 MB'ı her zaman
/// boş bırakılır (o kadar da yoksa süren iş bitmeden yenisi başlamaz); süren işlerin belleğinin yarısı `avail`'den zaten düşmüştür, ikinci kez sayılmaz. Taban, orta boy
/// tek jar bütün sırayı bekletmesin diyedir. Bellek bolsa sınır, 3,5 GB her an boş kalacak biçimde büyür (en çok
/// toplam belleğin beşte biri). `avail` 0: bilinmiyor.
fn budget_for(total: u64, avail: u64, held: u64) -> u64 {
    let base = (total / 12).clamp(512 * MB, 1536 * MB);
    if avail != 0 && avail < 2048 * MB {
        if avail < 200 * MB {
            return 0;
        }
        return (avail - 200 * MB + held / 2).clamp(256 * MB, base);
    }
    avail.saturating_sub(3584 * MB).min(total / 5).max(base)
}

/// Bir jar'ın tam analizinin tepe belleği. Küçük jar'da ölçülen en çok 17-20 kat (tek tük 30'u `budget_for`'un boş
/// bıraktığı pay karşılar); büyük jar'ların çoğu ses ve
/// doku olduğu için kat hızla düşer (ölçülen: 9 MB 185, 44 MB 691, 51 MB 709, 200 MB 482, 486 MB 528 MB).
pub fn jar_cost(size: u64) -> u64 {
    let (small, mid) = (size.min(8 * MB), size.clamp(8 * MB, 64 * MB) - 8 * MB);
    small * 20 + mid * 15 + size.saturating_sub(64 * MB).saturating_mul(2) + 16 * MB
}

fn lock() -> MutexGuard<'static, (usize, u64)> {
    ACTIVE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ağır analiz izni; bırakılınca sıradaki başlar.
pub struct Permit {
    cost: u64,
    // İş parçacığına bağlıdır (derinlik sayacı), başka iş parçacığına taşınamaz.
    _local: std::marker::PhantomData<*const ()>,
}

/// Ağır analizden (arşiv / yerel kod çözümleme) hemen önce alınır. Aynı iş parçacığı iç içe alabilir.
/// `cost`: işin tahmini tepe belleği (bayt); bütçeye tek başına sığmayan iş yalnız çalışır.
/// KURAL: izin elindeyken başka iş parçacıklarının işi beklenmez; yoksa kilitlenir.
pub fn permit(cost: u64) -> Permit {
    let outer = DEPTH.get() == 0;
    if outer {
        let mut g = lock();
        while g.0 > 0 {
            let avail = crate::disk::avail_phys();
            if g.1.saturating_add(cost) <= budget_for(*TOTAL, avail, g.1) && g.0 < *MAX_ACTIVE {
                break;
            }
            // Bellek başka programlarca da boşaltılabilir; bu yüzden süreli beklenir.
            g = FREED
                .wait_timeout(g, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        g.0 += 1;
        g.1 += cost;
    }
    DEPTH.set(DEPTH.get() + 1);
    Permit {
        cost: if outer { cost } else { 0 },
        _local: std::marker::PhantomData,
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let d = DEPTH.get() - 1;
        DEPTH.set(d);
        if d == 0 {
            let mut g = lock();
            g.0 -= 1;
            g.1 -= self.cost;
            drop(g);
            // Bekleyenlerin bellek ihtiyacı farklı: biri sığmazsa öteki sığabilir.
            FREED.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_scales_with_cores_and_memory() {
        assert_eq!([1, 2, 4, 6, 12, 32].map(max_for), [1, 1, 2, 4, 8, 8]);
        // Bellek darken 200 MB dokunulmaz.
        assert_eq!(budget_for(16384 * MB, 100 * MB, 900 * MB), 0);
        assert_eq!(budget_for(16384 * MB, 300 * MB, 0), 256 * MB);
        assert_eq!(budget_for(16384 * MB, 600 * MB, 0), 400 * MB);
        assert_eq!(budget_for(16384 * MB, 1500 * MB, 0), 1300 * MB);
        // Süren işlerin yarısı geri eklenir, taban sınırı aşılmaz.
        assert_eq!(budget_for(16384 * MB, 600 * MB, 400 * MB), 600 * MB);
        assert_eq!(budget_for(16384 * MB, 1500 * MB, 1200 * MB), 16384 * MB / 12);
        // Ölçülen tepelerin altında kalmamalı: (boyut, tepe) MB.
        for (size, peak) in [
            (8, 135),
            (9, 185),
            (23, 324),
            (44, 691),
            (51, 709),
            (200, 482),
            (486, 528),
        ] {
            assert!(jar_cost(size * MB) >= peak * MB, "{size} MB");
        }
        // Boş bellek bilinmiyor ya da orta: taban.
        assert_eq!(budget_for(4096 * MB, 0, 0), 512 * MB);
        assert_eq!(budget_for(65536 * MB, 0, 0), 1536 * MB);
        assert_eq!(budget_for(16384 * MB, 3000 * MB, 0), 16384 * MB / 12);
        // Bol: büyür, ama toplamın beşte birini geçmez.
        assert_eq!(budget_for(16384 * MB, 6584 * MB, 0), 3000 * MB);
        assert_eq!(budget_for(16384 * MB, 14000 * MB, 0), 16384 * MB / 5);
    }

    #[test]
    fn permits_are_bounded_and_reentrant() {
        let (now, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..24 {
                s.spawn(|| {
                    let _a = permit(MB);
                    let _b = permit(MB);
                    peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    now.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        assert!(peak.load(Ordering::SeqCst) <= *MAX_ACTIVE);
        assert_eq!(DEPTH.get(), 0);
        // Bütçeden büyük iş de sırası gelince çalışır.
        drop(permit(u64::MAX / 2));
    }
}
