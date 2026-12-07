package obf;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
public class Enc {
  static String x(String s, int k){ char[] c=s.toCharArray(); for(int i=0;i<c.length;i++) c[i]=(char)(c[i]^((k+i)%251)); return new String(c);}
  static String b(String s){ StackTraceElement t=Thread.currentThread().getStackTrace()[2]; int k=(t.getClassName()+t.getMethodName()).hashCode(); byte[] b=Base64.getDecoder().decode(s); for(int i=0;i<b.length;i++) b[i]^=(byte)(k>>((i%4)*8)); return new String(b, StandardCharsets.UTF_8);}
  static String t(int[] a){ StringBuilder sb=new StringBuilder(); for(int v: a) sb.append((char)(v^0x5A)); return sb.toString();}
  static final String A = x("LaefJy\u007fo", 7);
  public void w(){ System.out.println(x("gN^EOMQ\u0011V\u00cfZLW\u0017\u272b", 42)); }
  public void y(){ System.out.println(b("TsEVnH3WDrl1x1yacccVnQ==")); }
  public void z(){ System.out.println(t(new int[]{27,51,55,24,53,46})); }
  public static void main(String[] a){ new Enc().w(); new Enc().y(); new Enc().z(); System.out.println(A); }
}
