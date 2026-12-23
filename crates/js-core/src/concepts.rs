//! Kanıt kavramlarının (M_ATTACK_ENTITY, X_PLAYER_ROTATE ...) sade Türkçe açıklamaları.
//! Rapordaki ve Kod İnceleme penceresindeki "bu kod ne işe yarıyor" satırları buradan gelir.

static CONCEPT_TR: &[(&str, &str)] = &[
    // --- Minecraft sınıflarına başvurular (C_) ---
    (
        "C_ABSTRACT_CLIENT_PLAYER",
        "Oyuncu modelinin (istemci tarafı) sınıfını kullanıyor.",
    ),
    (
        "C_CLICK_SLOT_PKT",
        "Sunucuya 'envanterde şu yuvaya tıkladım' paketini kendisi oluşturuyor.",
    ),
    (
        "C_CLIENT_PLAYER",
        "Bu bilgisayardaki oyuncunun (senin karakterinin) sınıfını kullanıyor.",
    ),
    ("C_ELYTRA_ITEM", "Elytra eşyasını kullanıyor."),
    (
        "C_END_CRYSTAL",
        "End kristali varlığını kullanıyor (kristal patlatma hileleriyle ilişkili).",
    ),
    (
        "C_ENTITY_HIT",
        "Nişangahın bir varlığa (oyuncu/mob) denk geldiği sonucu okuyor.",
    ),
    ("C_FIREWORK_ENTITY", "Havai fişek varlığını kullanıyor."),
    ("C_FIREWORK_ITEM", "Havai fişek eşyasını kullanıyor."),
    (
        "C_INTERACT_ENTITY_PKT",
        "Sunucuya 'bu varlığa vurdum/etkileştim' paketini kendisi oluşturuyor.",
    ),
    (
        "C_INTERACT_ITEM_PKT",
        "Sunucuya 'elimdeki eşyayı kullandım' paketini kendisi oluşturuyor.",
    ),
    (
        "C_LOOK_PKT",
        "Sunucuya 'şu yöne bakıyorum' paketini kendisi oluşturuyor.",
    ),
    ("C_MINECRAFT_CLIENT", "Minecraft istemcisinin ana sınıfına erişiyor."),
    ("C_PLAYER", "Oyuncu sınıfını kullanıyor."),
    (
        "C_RESPAWN_ANCHOR",
        "Yeniden doğma çapasını kullanıyor (çapa patlatma hileleriyle ilişkili).",
    ),
    (
        "C_SELECT_SLOT_PKT",
        "Sunucuya 'şu hotbar yuvasını seçtim' paketini kendisi oluşturuyor.",
    ),
    (
        "C_SERVER_SIDE",
        "Sunucu tarafı koduna ait (istemci hilesi olmadığını gösteren işaret).",
    ),
    ("C_SPLASH_POTION_ITEM", "Atılabilir iksir eşyasını kullanıyor."),
    // --- Alan (değişken) okuma/yazma (F_) ---
    ("F_ABILITY_FLY", "Oyuncunun 'uçabilir' iznini okuyor/değiştiriyor."),
    ("F_ATTACK_COOLDOWN", "Saldırı bekleme sayacını okuyor/değiştiriyor."),
    (
        "F_BREAKING_COOLDOWN",
        "Blok kırma bekleme süresini okuyor/değiştiriyor.",
    ),
    ("F_CROSSHAIR_TARGET", "Nişangahın şu an neye baktığını (hedefi) okuyor."),
    (
        "F_CURRENT_BREAKING_PROGRESS",
        "Kırılan bloğun ilerleme değerini okuyor/değiştiriyor.",
    ),
    (
        "F_CURRENT_SCREEN",
        "Şu an hangi ekranın (envanter, menü) açık olduğunu okuyor.",
    ),
    ("F_FALL_DISTANCE", "Düşme mesafesini okuyor/değiştiriyor."),
    ("F_HIT_MISS", "Vuruşun boşa gittiği (ıskaladığı) bilgisini kullanıyor."),
    ("F_ITEM_ELYTRA", "Elytra eşyasına başvuruyor."),
    ("F_ITEM_FIREWORK", "Havai fişek eşyasına başvuruyor."),
    ("F_ITEM_TOTEM", "Ölümsüzlük totemine başvuruyor."),
    (
        "F_ITEM_USE_COOLDOWN",
        "Eşya kullanma bekleme süresini okuyor/değiştiriyor.",
    ),
    ("F_JUMP_COOLDOWN", "Zıplama bekleme süresini okuyor/değiştiriyor."),
    ("F_JUMP_KEY", "Zıplama tuşunun durumunu kullanıyor."),
    ("F_OFF_HAND", "Sol el (ikinci el) yuvasına başvuruyor."),
    (
        "F_PKT_ON_GROUND",
        "Sunucuya giden hareket paketindeki 'yerdeyim' bilgisini değiştiriyor.",
    ),
    ("F_SELECTED_SLOT", "Seçili hotbar yuvasını okuyor/değiştiriyor."),
    (
        "F_SHAPE_COLLIDER",
        "Blokların çarpışma (içinden geçilemezlik) şeklini kullanıyor.",
    ),
    ("F_SHAPE_OUTLINE", "Blokların dış çizgi şeklini kullanıyor."),
    ("F_SLOT_SWAP", "Envanterde 'yer değiştir' tıklama türünü kullanıyor."),
    (
        "F_START_FALL_FLYING_MODE",
        "Elytra ile süzülmeyi başlatma ayarını kullanıyor.",
    ),
    (
        "F_STEP_HEIGHT",
        "Oyuncunun tek adımda çıkabildiği yüksekliği okuyor/değiştiriyor.",
    ),
    // --- Minecraft metotları (M_) ---
    ("M_ATTACK_BLOCK", "Blok kırmaya başlama çağrısı."),
    (
        "M_ATTACK_COOLDOWN_PROGRESS",
        "Saldırının ne kadar dolduğunu (vuruş gücünü) okuyor.",
    ),
    (
        "M_ATTACK_ENTITY",
        "Bir varlığa (oyuncu/mob) vurma çağrısı: saldırıyı kodla tetikleyebilir.",
    ),
    (
        "M_ATTRIBUTE_VALUE",
        "Oyuncu özelliğinin (menzil, hız vb.) değerini okuyor.",
    ),
    (
        "M_CLICK_SLOT",
        "Envanterde bir yuvaya tıklama çağrısı: eşyaları kodla taşıyabilir.",
    ),
    (
        "M_CLIENT_TICK",
        "Her oyun karesinde (saniyede 20 kez) çalışan istemci döngüsü.",
    ),
    ("M_COLLISION_SHAPE", "Blokların çarpışma şeklini hesaplayan metot."),
    ("M_DO_ATTACK", "Sol tık saldırısını yapan istemci metodu."),
    ("M_DO_ITEM_USE", "Sağ tık eşya kullanımını yapan istemci metodu."),
    (
        "M_ENTITY_RAYCAST",
        "Bakış yönünde hangi varlığın olduğunu hesaplayan ışın taraması.",
    ),
    ("M_FALL_FLYING", "Elytra ile süzülme durumunu okuyor."),
    (
        "M_GET_ENTITIES",
        "Dünyadaki tüm varlıkların listesini alıyor (hedef aramak için kullanılabilir).",
    ),
    (
        "M_GET_PLAYERS",
        "Dünyadaki tüm oyuncuların listesini alıyor (hedef aramak için kullanılabilir).",
    ),
    ("M_GET_STEP_HEIGHT", "Adım yüksekliğini veren metot."),
    ("M_HANDLE_BLOCK_BREAKING", "Basılı tutarak blok kırmayı yöneten metot."),
    ("M_HANDLE_INPUT", "Tuş/fare girdilerini işleyen metot."),
    (
        "M_HAS_OUTLINE_CLIENT",
        "Varlığın dış çizgiyle (parlayarak) gösterilip gösterilmeyeceğini belirleyen metot.",
    ),
    (
        "M_INTERACT_BLOCK",
        "Bir bloğa sağ tıklama (blok koyma/kullanma) çağrısı.",
    ),
    ("M_INTERACT_ITEM", "Elindeki eşyayı kullanma çağrısı."),
    ("M_INV_GET_STACK", "Envanterdeki bir yuvanın eşyasını okuyor."),
    ("M_INV_SET_STACK", "Envanterdeki bir yuvaya eşya yazıyor."),
    ("M_IS_CLIMBING", "Oyuncunun tırmanıp tırmanmadığını belirleyen metot."),
    ("M_IS_ON_GROUND", "Oyuncunun yerde olup olmadığını okuyor."),
    (
        "M_IS_USING_ITEM",
        "Oyuncunun eşya kullanıp kullanmadığını (yeme, kalkan) okuyor.",
    ),
    ("M_ITEM_USE", "Eşya kullanma metodu."),
    ("M_JUMP", "Zıplatma metodu."),
    ("M_KEY_IS_PRESSED", "Bir tuşun basılı olup olmadığını okuyor."),
    (
        "M_KEY_SET_PRESSED",
        "Bir tuşu kodla 'basılı' yapıyor (oyuncu basmadan tuşa basar).",
    ),
    ("M_KEY_WAS_PRESSED", "Bir tuşa basılıp basılmadığını okuyor."),
    ("M_OFFHAND_STACK", "Sol eldeki eşyayı okuyor."),
    (
        "M_ON_EXPLOSION",
        "Sunucudan gelen patlama paketini (patlama itmesi dahil) işleyen metot.",
    ),
    (
        "M_ON_VELOCITY",
        "Sunucudan gelen vuruş geri tepmesi (hız / knockback) paketini işleyen metot.",
    ),
    ("M_PUSH_AWAY", "Varlıkların birbirini itmesini sağlayan metot."),
    ("M_REACH_CLIENT", "İstemcinin vuruş/etkileşim menzilini veren metot."),
    (
        "M_REACH_PLAYER",
        "Oyuncunun varlık/blok etkileşim menzilini veren metot.",
    ),
    ("M_SCREEN_UI", "Ekran (menü) arayüzünü çizen/yöneten metot."),
    ("M_SET_PITCH", "Oyuncunun yukarı-aşağı bakış açısını değiştiriyor."),
    ("M_SET_VELOCITY_CLIENT", "Varlığın hızını istemcide ayarlayan metot."),
    (
        "M_SHOULD_DRAW_SIDE",
        "Bir blok yüzünün çizilip çizilmeyeceğini belirleyen metot (X-Ray ile ilişkili).",
    ),
    ("M_SLOT_CLICK_HANDLER", "Envanter tıklamalarını işleyen metot."),
    ("M_START_FALL_FLYING", "Elytra ile süzülmeyi başlatan metot."),
    (
        "M_CAN_GLIDE",
        "Oyuncunun süzülmeye başlayıp başlayamayacağını söyleyen kontrol (yalnızca okumak müdahale değildir).",
    ),
    (
        "M_TARGETING_MARGIN",
        "Varlığın vuruş kutusu payını veren metot (büyütülürse HitBox hilesi).",
    ),
    ("M_TICK_MOVEMENT", "Oyuncu hareketini her karede güncelleyen metot."),
    ("M_TRY_USE_TOTEM", "Ölümsüzlük totemini kullanmayı deneyen metot."),
    (
        "M_UPDATE_CROSSHAIR",
        "Nişangahın neye baktığını hesaplayan metot (menzil burada belirlenir).",
    ),
    ("M_USE_ON_BLOCK", "Eşyayı bir blok üzerinde kullanan metot."),
    // --- Genel kod kalıpları (X_) ---
    (
        "X_ATAN2",
        "Açı hesabı (Math.atan2): hedefe dönmek için gereken yönü hesaplar.",
    ),
    ("X_DEATH_EVENT", "Ölüm olayını dinliyor."),
    ("X_FAKE_PLAYER", "Sahte (kopya) oyuncu varlığı oluşturuyor."),
    ("X_INPUT_WRITE", "Hareket girdisine (ileri/yan) kodla değer yazıyor."),
    ("X_JUMP_CONST", "Zıplama ile ilgili sabit bir değeri değiştiriyor."),
    (
        "X_MODIFY_VALUE",
        "Mixin ile Minecraft kodundaki sabit bir sayıyı değiştiriyor.",
    ),
    (
        "X_REACH_VALUE",
        "Nişangâh menzilini büyütüyor ya da nişangâhın gösterdiği hedefi değiştiriyor.",
    ),
    (
        "X_NEW_POS_PKT",
        "Kodla konum taşıyan bir hareket paketi üretip sunucuya gönderiyor.",
    ),
    ("X_MOVE_KEYS", "Hareket tuşlarını (W A S D) kullanıyor."),
    ("X_NET_RECEIVER", "Sunucudan gelen paketleri dinliyor."),
    ("X_NEW_BLOCKHIT", "Kodla yeni bir 'bloğa bakıyorum' sonucu üretiyor."),
    (
        "X_NEW_MOVE_PKT",
        "Kodla yeni bir hareket paketi üretip sunucuya gönderiyor.",
    ),
    (
        "X_PLAYER_ROTATE",
        "Oyuncunun bakış yönünü kodla çeviriyor (oyuncu fareyi oynatmadan).",
    ),
    ("X_RAW_KEY", "Tuş durumunu doğrudan işletim sisteminden okuyor."),
    ("X_SORT", "Bir listeyi sıralıyor (ör. en yakın hedefi seçmek için)."),
    (
        "X_TICK_EVENT",
        "Her oyun karesinde çalışan olay dinleyicisi (sürekli çalışan kod).",
    ),
    (
        "X_TIMER",
        "Zamanlayıcı veya rastgele sayı kullanıyor (tıklamalara insan gibi gecikme vermek için).",
    ),
    ("X_USE_ITEM_EVENT", "Eşya kullanma olayını dinliyor."),
    (
        "X_VIA_COMPAT",
        "Sürüm uyumluluk katmanına ait (hile olmadığını gösteren işaret).",
    ),
];

/// Bir kavram kodunun sade Türkçe açıklaması (bilinmiyorsa boş).
pub fn concept_tr(code: &str) -> String {
    if let Some(text) = code.strip_prefix("S:") {
        return format!("Kodun içinde '{text}' metni geçiyor (bu metin hile davranışının parçası olarak aranır).");
    }
    CONCEPT_TR
        .iter()
        .find(|(k, _)| *k == code)
        .map(|(_, v)| v.to_string())
        .unwrap_or_default()
}

/// Kanıt türünün (ref / call / hook / mod / hint ...) sade adı.
pub fn kind_plain(kind: &str) -> &'static str {
    match kind {
        "ref" => "başvuru",
        "call" | "access" => "çağrı",
        "hook" => "Minecraft koduna eklenen kanca (mixin)",
        "mod" => "Minecraft kodunu değiştiren mixin",
        "hint" => "ipucu",
        _ => "kanıt",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::SIGNATURES;

    #[test]
    fn every_signature_concept_has_text() {
        let mut missing: Vec<&str> = Vec::new();
        for s in SIGNATURES {
            for g in s.groups.iter().chain(s.unit_groups.iter()) {
                for a in g.iter() {
                    if concept_tr(a.concept).is_empty() && !missing.contains(&a.concept) {
                        missing.push(a.concept);
                    }
                }
            }
            for a in s.exclude.iter() {
                if concept_tr(a.concept).is_empty() && !missing.contains(&a.concept) {
                    missing.push(a.concept);
                }
            }
        }
        assert!(missing.is_empty(), "açıklaması olmayan kavramlar: {:?}", missing);
    }
}
