// Arka plandaki halka: beyaz / renkli halka, dışa doğru nokta doku, üstünde kum (gren).
// Programda iki geçişte çizilir: ALAN ışığı (ağır, yumuşak kısım) küçük bir dokuya hesaplar, DOKU nokta ve kumu
// tam çözünürlükte işler. İkisi de tanımlı değilse (HTML rapor) hepsi tek geçiştir.
uniform vec2 R;
uniform float S;
uniform float T,X,G,M,E,I,Y,Q;
uniform vec3 F;
uniform vec4 W;
uniform vec3 A[3],B[3];
uniform vec4 D[4];
#ifdef DOKU
uniform sampler2D alan;
#endif
// smoothstep ile aynı; kenarlar ters sırada verilse de her ekran kartında aynı sonucu verir
float gecis(float a,float b,float x){
  float t=clamp((x-a)/(b-a),0.,1.);
  return t*t*(3.-2.*t);
}
float h(vec2 p){
  vec3 q=fract(vec3(p.xyx)*.1031);
  q+=dot(q,q.yzx+33.33);
  return fract((q.x+q.y)*q.z);
}
float vn(vec2 p){
  vec2 i=floor(p),f=p-i;
  f=f*f*f*(f*(f*6.-15.)+10.);
  return mix(mix(h(i),h(i+vec2(1,0)),f.x),mix(h(i+vec2(0,1)),h(i+vec2(1,1)),f.x),f.y);
}
float fb(vec2 p){
  float a=.5,v=0.;
  for(int i=0;i<5;i++){
    v+=a*vn(p);
    p=mat2(1.6,1.2,-1.2,1.6)*p+17.3;
    a*=.5;
  }
  return v;
}
// x: ışığın gücü, y: yeni rengin payı
vec2 isik(vec2 fc){
  vec2 z=(fc-.5*R)/R.y,p=z;
  vec2 fd=z-F.xy;
  float fe=exp(-dot(fd,fd)*18.)*F.z;
  p-=fd*fe*.35;
  float hl=0.;
  for(int i=0;i<4;i++){
    float r=distance(z,D[i].xy),w=D[i].z;
    float b=(r-w*1.05)/(.05+w*.10);
    float q=exp(-b*b)*exp(-w*2.)*D[i].w;
    hl+=q;
    p+=(z-D[i].xy)/(r+.02)*q*.05;
  }
  p-=vec2(X,Y);
  float b=0.;
  float r=length(p),an=atan(p.x,p.y)/6.28318;
  an=an<0.?an+1.:an;
  float dn=T*.07,cs=cos(dn),sn=sin(dn);
  vec2 q=mat2(cs,-sn,sn,cs)*p;
  vec2 wq=vec2(fb(q*2.4+T*.05),fb(q*2.4+9.2-T*.04));
  float du=fb(q*2.8+wq*1.7+vec2(0.,T*.05));
  float R0=mix(mix(.405,.285,M),.42,Q)*(.90+.10*E),d=r-R0+(du-.47)*mix(.17,.11,M);
  float dis=exp(-max(d,0.)*mix(6.2,9.,M))*(.42+1.05*du),ic=exp(-d*d*mix(520.,900.,M));
  b=d>0.?dis:exp(-d*d*mix(150.,260.,M))*(.42+1.05*du);
  b+=ic*.24;
  float ya=gecis(I+.03,I-.03,an)*max(gecis(-.02,.17,an),gecis(.93,1.,I));
  ya=max(ya,gecis(.93,1.,I));
  float bas=exp(-pow(min(abs(an-I),1.-abs(an-I))*18.,2.));
  b*=mix(1.,.20+.80*ya+bas*.35*gecis(.02,.12,I)*(1.-gecis(.93,1.,I)),M);
  b*=.35+.65*E;
  b*=mix(1.,gecis(0.,.26,(fc.x-.08*R.x-400.*S)/R.x),M);
  b+=hl*.30+fe*.05*b;
  float kr=gecis(W.z,W.z-.30,distance(z,W.xy)+(fb(z*3.)-.5)*.35);
  b+=kr*(1.-kr)*W.w*.7*gecis(.0,.3,b+.12);
  b=max(b*G,0.)*mix(1.,gecis(.62,.24,.5*R.x/R.y-z.x),Q);
  return vec2(b,kr);
}
void main(){
  vec2 fc=gl_FragCoord.xy;
#ifdef ALAN
  renk_cikis=vec4(isik(fc),0.,1.);
#else
#ifdef DOKU
  vec2 is=texture(alan,fc/R).xy;
#else
  vec2 is=isik(fc);
#endif
  float b=is.x,kr=is.y;
  vec2 g=floor(fc/max(1.,floor(S+.25)));
  float n=h(g),n2=h(g+71.3);
  float hu=max(6.,floor(R.y/96.));
  mat2 ro=mat2(.7071,.7071,-.7071,.7071);
  vec2 ic0=fract(ro*fc/hu)-.5;
  vec3 c0=mix(A[1],B[1],kr),c1=mix(A[0],B[0],kr),c2=mix(A[2],B[2],kr),bg=vec3(.047,.047,.051);
  float kn=(n-.5)*.34*gecis(.01,.22,b)*(1.-.5*gecis(.6,1.,b)),bb=b+kn;
  vec3 col=mix(bg,c0,gecis(.02,.34,bb));
  col=mix(col,c1,gecis(.24,.66,bb));
  col=mix(col,c2,gecis(.62,1.08,bb));
  col=mix(col,vec3(1.),gecis(1.05,1.6,bb)*mix(.22,.55,step(max(c2.r,max(c2.g,c2.b))-min(c2.r,min(c2.g,c2.b)),.2)));
  {
    float ra=.64*sqrt(clamp(b*1.05,0.,1.))+(n-.5)*.15,aa=.9/hu,mk=1.-gecis(ra-aa,ra+aa,length(ic0));
    mk*=gecis(.025,.09,b);
    vec3 pc=mix(mix(c0,c1,.75),mix(c1,c2,gecis(.30,.80,b)),gecis(.04,.34,b))*(.84+.32*n2);
    col=mix(mix(mix(bg,col,.42),pc,mk),col,gecis(.50,.98,b));
  }
  float sa=gecis(.15,.45,max(c1.r,max(c1.g,c1.b))-min(c1.r,min(c1.g,c1.b)));
  float gr=(n-.5)*1.0+(h(floor(g*.5)+9.1)-.5)*.72;
  gr*=gecis(.05,.45,b);
  vec3 ko=col*vec3(.34,.16,.20)+c0*.14,ac=mix(col,mix(c2,vec3(1.,.90,.80),.22),.85);
  col=mix(col,gr<0.?mix(col,ko,min(-gr*1.05,1.)):mix(col,ac,min(gr*.72,1.)),sa);
  renk_cikis=vec4(col+(n2-.5)/160.,1.);
#endif
}
