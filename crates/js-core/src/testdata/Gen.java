import java.util.Base64;
import java.nio.charset.StandardCharsets;
public class Gen {
  static String x(String s, int k){ char[] c=s.toCharArray(); for(int i=0;i<c.length;i++) c[i]=(char)(c[i]^((k+i)%251)); return new String(c);}
  static String b(String s, String cls, String m){ int k=(cls+m).hashCode(); byte[] b=s.getBytes(StandardCharsets.UTF_8); for(int i=0;i<b.length;i++) b[i]^=(byte)(k>>((i%4)*8)); return Base64.getEncoder().encodeToString(b);}
  static String esc(String s){ StringBuilder o=new StringBuilder(); for(char c: s.toCharArray()){ if(c<32||c>126||c=='"'||c=='\\') o.append(String.format("\\u%04x",(int)c)); else o.append(c);} return o.toString();}
  public static void main(String[] a){
    System.out.println(esc(x("KillAura", 7)));
    System.out.println(esc(x("Merhaba dünya ✓", 42)));
    System.out.println(b("TriggerBot aktif", "obf.Enc", "y"));
    int[] t=new int[]{'A','i','m','B','o','t'}; for(int i=0;i<t.length;i++) t[i]^=0x5A; StringBuilder sb=new StringBuilder(); for(int v: t) sb.append(v).append(','); System.out.println(sb);
  }
}
