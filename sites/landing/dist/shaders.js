// GLSL for the resin and metal pictures.
// The first hit is a real mesh (true bevels, smooth edges). What a ray meets
// after that is traced against the list of rounded boxes in the scene:
// refraction, colour absorbed by the resin, inner reflections, other slabs.
export const MAXB = 34;
const HEAD = '#version 300 es\nprecision highp float; precision highp int; precision highp sampler2D;\n';

const common = /* glsl */`
#define MAXB ${MAXB}
uniform int uN;
uniform vec4 bp[MAXB]; // centre, cos yaw
uniform vec4 bh[MAXB]; // half size, sin yaw
uniform vec4 bc[MAXB]; // absorption (or albedo for metal), kind 1 resin 2 metal
uniform vec4 bs[MAXB]; // scatter colour, scatter density
uniform float br[MAXB]; // corner radius
uniform vec3 uBg;
uniform float uTurnL;

vec3 toL(int i, vec3 p){ p-=bp[i].xyz; float c=bp[i].w,s=bh[i].w; return vec3(c*p.x-s*p.z,p.y,s*p.x+c*p.z); }
vec3 dirL(int i, vec3 d){ float c=bp[i].w,s=bh[i].w; return vec3(c*d.x-s*d.z,d.y,s*d.x+c*d.z); }
vec3 dirW(int i, vec3 d){ float c=bp[i].w,s=bh[i].w; return vec3(c*d.x+s*d.z,d.y,-s*d.x+c*d.z); }

float hash(vec2 p){ vec3 q=fract(vec3(p.xyx)*.1031); q+=dot(q,q.yzx+33.33); return fract((q.x+q.y)*q.z); }

float exitRB(vec3 ro, vec3 rd, vec3 h, float r, out vec3 n){
  vec3 m=1./(rd+vec3(equal(rd,vec3(0.)))*1e-6);
  vec3 s=sign(m);
  vec3 t3=(s*h-ro)*m;
  float t; 
  if(t3.x<t3.y&&t3.x<t3.z){t=t3.x;n=vec3(s.x,0.,0.);} else if(t3.y<t3.z){t=t3.y;n=vec3(0.,s.y,0.);} else {t=t3.z;n=vec3(0.,0.,s.z);}
  t=max(t,0.);
  vec3 p=ro+rd*t; vec2 q=abs(p.xz)-(h.xz-r);
  if(q.x>0.&&q.y>0.&&dot(q,q)>r*r){
    vec2 c=sign(p.xz)*(h.xz-r); vec2 o=ro.xz-c; float a=dot(rd.xz,rd.xz)+1e-7,b=dot(o,rd.xz),d=b*b-a*(dot(o,o)-r*r);
    t=max((-b+sqrt(max(d,0.)))/a,0.); vec2 nn=normalize(o+rd.xz*t); n=vec3(nn.x,0.,nn.y);
  }
  return t;
}
bool hitRB(vec3 ro, vec3 rd, vec3 h, float r, out float tN, out float tF, out vec3 n){
  vec3 m=1./(rd+vec3(equal(rd,vec3(0.)))*1e-6);
  vec3 k=abs(m)*h, a=-m*ro-k, b=-m*ro+k;
  tN=max(max(a.x,a.y),a.z); tF=min(min(b.x,b.y),b.z);
  if(tN>tF||tF<0.) return false;
  n=-sign(rd)*step(a.yzx,a.xyz)*step(a.zxy,a.xyz);
  if(tN>0.){
    vec3 p=ro+rd*tN; vec2 q=abs(p.xz)-(h.xz-r);
    if(q.x>0.&&q.y>0.&&dot(q,q)>r*r){
      vec2 c=sign(p.xz)*(h.xz-r); vec2 o=ro.xz-c; float A=dot(rd.xz,rd.xz)+1e-7,B=dot(o,rd.xz),d=B*B-A*(dot(o,o)-r*r);
      if(d<0.) return false;
      float t=(-B-sqrt(d))/A; p=ro+rd*t; if(t<0.||abs(p.y)>h.y) return false;
      tN=t; vec2 nn=normalize(o+rd.xz*t); n=vec3(nn.x,0.,nn.y);
    }
  }
  return true;
}
`;

export const vert = HEAD + /* glsl */`
uniform mat4 modelMatrix, viewMatrix, projectionMatrix;
layout(location=0) in vec3 position; layout(location=1) in vec3 normal;
centroid out vec3 vP; centroid out vec3 vN; centroid out vec3 vL; centroid out vec3 vLN;
void main(){
  vec4 w=modelMatrix*vec4(position,1.); vP=w.xyz; vL=position; vLN=normal;
  vN=transpose(inverse(mat3(modelMatrix)))*normal;
  gl_Position=projectionMatrix*viewMatrix*w;
}`;

const env = /* glsl */`
uniform vec2 uLight; // pointer moves the softboxes a little
float card(vec2 uv, vec2 c, vec2 h, float s){ vec2 q=abs(uv-c)-h; return smoothstep(s,-s,q.x)*smoothstep(s,-s,q.y); }
// the studio: white cyc below, dark ceiling, one big softbox, a strip left, a scrim right, black flags
vec3 env(vec3 d, float rough){
  float b=.05+rough*1.1;
  float up=d.y;
  vec3 c=mix(uBg*.92, vec3(.17,.185,.20), smoothstep(-.05-rough*.4,.42+rough*.5,up));
  // behind the camera the room is dark
  float back=smoothstep(.2,.95,d.z)*smoothstep(-.25-rough*.3,.15+rough*.3,up);
  c=mix(c,vec3(.10,.11,.12),back*.85*(1.-rough*.6));
  if(up>.02){
    vec2 uv=d.xz/up+uLight*.5;
    float k=card(uv,vec2(-.15,-.75),vec2(1.15,.72),b*(1.+rough*2.));
    c+=vec3(3.1,3.12,3.15)*k*(.72+.28*smoothstep(1.2,-1.2,uv.x+uv.y))*(1.-.55*rough);
    c+=vec3(1.6)*card(uv,vec2(1.25,-.3),vec2(.025,.8),b*.35)*(1.-.8*rough);
    k=card(uv,vec2(.2,1.55),vec2(.8,.12),b*1.3);
    c+=vec3(1.5)*k*(1.-.6*rough);
  }
  if(d.x<-.02){
    vec2 uv=d.zy/-d.x+vec2(uLight.x*.4,0.);
    c+=vec3(3.6,3.68,3.8)*card(uv,vec2(.12,.55),vec2(.2,.62),b)*(1.-.5*rough);
    c+=vec3(5.5)*card(uv,vec2(-.02,-.30),vec2(.07,.5),b)*(1.-.7*rough); // tall strip standing on the floor
  }
  if(d.x>.02){
    vec2 uv=d.zy/d.x+vec2(uLight.x*.4,0.);
    c+=vec3(1.5,1.48,1.45)*card(uv,vec2(.05,.42),vec2(.62,.46),b*1.4)*(1.-.4*rough);
    c+=vec3(3.4)*card(uv,vec2(.62,-.30),vec2(.20,.42),b*1.6)*(1.-.7*rough);
  }
  return c;
}
`;

const floorS = /* glsl */`
uniform sampler2D tShadow; uniform vec4 uFloor; // y, centre x, centre z, half size
vec3 floorT(vec2 xz){ vec2 uv=(xz-uFloor.yz)/uFloor.w*.5+.5; vec2 e=smoothstep(vec2(.5),vec2(.4),abs(uv-.5));
  vec3 s=textureLod(tShadow,uv,0.).rgb; return mix(vec3(1.),s,e.x*e.y); }
`;

const toneS = /* glsl */`
uniform float uExpo;
vec3 tone(vec3 c){ c*=uExpo; vec3 k=vec3(.80); vec3 hi=k+(1.-k)*(1.-exp(-(c-k)/(1.-k)*.55)); c=mix(c,hi,step(k,c)); 
  return mix(c*12.92,1.055*pow(max(c,1e-5),vec3(1./2.4))-.055,step(.0031308,c)); }
`;

const surface = /* glsl */`
uniform vec3 cameraPosition;
centroid in vec3 vP; centroid in vec3 vN; centroid in vec3 vL; centroid in vec3 vLN;
out vec4 oC;
uniform int uId; uniform float uRough; uniform float uTime;
uniform vec3 uWallN;
uniform sampler2D tDecal; uniform vec2 uYaw; uniform vec4 uDecal; uniform vec4 uDecalPos; uniform vec4 uDecalCol;
uniform float uDissolve; uniform float uHot; uniform float uGlow; uniform int uSteps; uniform float uSeal; uniform float uFade;
uniform int uMode; // 0 plain 1 workspace chunks 2 strata 3 column fill 4 rod pulse
uniform float uCut; uniform float uFill; uniform vec4 uCh; // changed chunk mask as ids
uniform float uChA; uniform vec3 uChCol; uniform vec4 uCyl; uniform float uTick;
uniform vec4 uKeys; uniform vec3 uAlb;
${common}
${env}
${floorS}
${toneS}

vec3 backdrop(vec3 p, vec3 d){
  vec3 c;
  if(d.y<-.001){ vec3 q=p+d*((uFloor.x-p.y)/d.y); c=uBg*floorT(q.xz); c=mix(c,uBg,smoothstep(4.,14.,length(q.xz))); }
  else { float away=smoothstep(.0,.5,dot(d,uWallN)); c=mix(env(d,.25),uBg*1.02,away*(1.-smoothstep(.25,.7,d.y))); }
  return c;
}
// what leaves one slab and meets the rest of the scene
vec3 outside(int skip, vec3 p, vec3 d, int steps){
  if(uMode==3) return uBg;
  vec3 T=vec3(1.),L=vec3(0.);
  for(int k=0;k<4;k++){
    if(k>=steps) break;
    float best=1e9,bf=0.; int bi=-1; vec3 bn;
    for(int i=0;i<MAXB;i++){ if(i>=uN) break; if(i==skip) continue;
      vec3 o=toL(i,p); vec3 e=dirL(i,d); 
      float r2=dot(bh[i].xyz,bh[i].xyz); float tb=dot(o,e); if(dot(o,o)-tb*tb>r2) continue;
      float a,b; vec3 n;
      if(hitRB(o,e,bh[i].xyz,br[i],a,b,n)&&b>.004&&max(a,0.)<best){best=max(a,0.);bf=b;bi=i;bn=n;} }
    if(bi<0) break;
    if(d.y<0.&&(uFloor.x-p.y)/d.y<best) break;
    vec3 wn=dirW(bi,bn);
    if(bc[bi].w>1.5){ // metal seen second hand
      vec3 r=reflect(d,wn); vec3 irr=mix(uBg*.8,vec3(1.1),wn.y*.5+.5);
      L+=T*(bc[bi].rgb*(irr*.55+env(r,.45)*.5)); return L; }
    float F=.04+.96*pow(1.-clamp(abs(dot(d,wn)),0.,1.),5.);
    float len=bf-best; float ds=bs[bi].w;
    vec3 S=bs[bi].rgb*(.62+.5*wn.y);
    L+=T*F*env(reflect(d,wn),.12);
    L+=T*(1.-F)*S*(1.-exp(-ds*len));
    T*=(1.-F)*exp(-(bc[bi].rgb+ds)*len);
    p+=d*(bf+.002); skip=bi;
  }
  return L+T*backdrop(p,d);
}

// content-defined cuts: four columns, each cut at its own places
float cutX(int i){ return i==0?-.52:i==1?.08:i==2?.50:9.; }
vec3 cutZ(int c){ return c==0?vec3(-.55,.02,.62):c==1?vec3(-.18,.34,.70):c==2?vec3(-.66,-.22,.40):vec3(-.40,.12,.55); }
int chunkOf(vec2 p){ int c=p.x<-.52?0:p.x<.08?1:p.x<.50?2:3; vec3 z=cutZ(c); int r=p.y<z.x?0:p.y<z.y?1:p.y<z.z?2:3; return c*4+r; }
float seamD(vec2 p){ float d=min(min(abs(p.x+.52),abs(p.x-.08)),abs(p.x-.5)); int c=p.x<-.52?0:p.x<.08?1:p.x<.50?2:3; vec3 z=cutZ(c); return min(d,min(min(abs(p.y-z.x),abs(p.y-z.y)),abs(p.y-z.z))); }
float changed(vec2 p){ if(uChA<.001) return 0.; float k=float(chunkOf(p)); return (abs(k-uCh.x)<.5||abs(k-uCh.y)<.5||abs(k-uCh.z)<.5)?uChA:0.; }

void medium(vec3 o, vec3 r, float t, inout vec3 T, inout vec3 L){
  vec3 sg=bc[uId].rgb; vec3 sc=bs[uId].rgb; float ds=bs[uId].w;
  int n=(uMode==1||uMode==3)?6:(uMode==2||uMode==4)?5:1; float dt=t/float(n);
  float hy=bh[uId].y;
  for(int i=0;i<6;i++){ if(i>=n) break;
    vec3 q=o+r*dt*(float(i)+.5); vec3 s=sg,c=sc; float k=ds;
    if(uMode==1){ float ch=changed(q.xz); s=mix(s,uChCol,ch); c=mix(c,vec3(.04,.12,.95),ch); k=mix(k,1.6,ch);
      float sm=smoothstep(.035,.0,seamD(q.xz))*uCut; k+=sm*1.1; }
    else if(uMode==2){ float f=.5+.5*sin(q.y*62.); s*=.72+.56*f; }
    else if(uMode==3){ float f=step(q.y,uFill); s=mix(vec3(.10,.05,.045),s,f); k=mix(.02,k,f); c=mix(vec3(.9),c,f); }
    else if(uMode==4){ float w=fract(q.x*.55-uTime*.8); float f=smoothstep(.0,.08,w)*smoothstep(.5,.3,w)*uFill; s=mix(s,uChCol,f); k=mix(k,9.,f); c=mix(c,vec3(.03,.1,.95),f); }
    float up=.70+.42*clamp(q.y/hy,-1.,1.);
    float a=exp(-k*dt);
    L+=T*c*up*(1.-a);
    T*=exp(-s*dt)*a;
  }
}
// the seed coin, milled steel, sunk in the slab
bool coin(vec3 o, vec3 r, float t, out vec3 n, out float th){
  vec3 p=o-uCyl.xyz; float R=uCyl.w,H=.045; float a=dot(r.xz,r.xz)+1e-7,b=dot(p.xz,r.xz),c=dot(p.xz,p.xz)-R*R; float d=b*b-a*c; if(d<0.) return false;
  float s=sqrt(d),t0=(-b-s)/a; float y=p.y+r.y*t0; 
  if(t0>0.&&abs(y)<H){ th=t0; n=normalize(vec3(p.x+r.x*t0,0.,p.z+r.z*t0)); return th<t; }
  th=(-sign(r.y)*H-p.y)/r.y; vec2 q=p.xz+r.xz*th; if(th>0.&&dot(q,q)<R*R&&th<t){ n=vec3(0.,-sign(r.y),0.); return true; }
  return false;
}
vec3 inside(vec3 P, vec3 d){
  int id=uId; vec3 h=bh[id].xyz; float rad=br[id];
  vec3 o=toL(id,P), r=dirL(id,d); o=clamp(o,-h*.999,h*.999);
  vec3 T=vec3(1.),L=vec3(0.);
  for(int b=0;b<4;b++){
    vec3 n; float t=exitRB(o,r,h,rad,n);
    if(uCyl.w>0.){ vec3 cn; float th; if(coin(o,r,t,cn,th)){ medium(o,r,th,T,L); vec3 w=dirW(id,cn); return L+T*vec3(.95,.72,.34)*1.4*env(reflect(dirW(id,r),w),.22); } }
    medium(o,r,t,T,L);
    vec3 p=o+r*t; float c=clamp(dot(r,n),0.,1.);
    vec3 e=refract(r,-n,1.49);
    if(dot(e,e)>0.){
      float F=.04+.96*pow(1.-clamp(dot(e,n),0.,1.),5.);
      L+=T*(1.-F)*outside(id,bp[id].xyz+dirW(id,p),dirW(id,e),uSteps);
      T*=F; if(F<.35) return L;
    }
    r=reflect(r,n); o=p-n*1e-3;
    if(max(T.r,max(T.g,T.b))<.01) return L;
  }
  // light still trapped after four turns: it leaves as the colour of the pigment
  return L+T*uBg*.7;
}
float occl(vec3 P, vec3 N, out vec3 tint){ // soft contact darkening of metal by what stands on it
  float a=1.; tint=vec3(1.);
  for(int i=0;i<MAXB;i++){ if(i>=uN) break; if(i==uId) continue; vec3 q=toL(i,P+N*.01); vec3 h=bh[i].xyz; 
    float gy=max(abs(q.y)-h.y,0.); if(gy>1.6) continue;
    vec2 e=abs(q.xz)-h.xz+br[i]; float s=length(max(e,0.))+min(max(e.x,e.y),0.)-br[i];
    float spread=.10+gy*.55+h.y*.22; float o=smoothstep(spread,-spread*.9,s)*exp(-gy*1.5);
    o*=max(dot(N,normalize(vec3(0.,q.y>0.?-1.:1.,0.)*1.+vec3(0.,.0001,0.))),0.)*.95+.05*step(s,.4);
    if(bc[i].w>1.5) a*=1.-o*.72; else { a*=1.-o*.5; tint*=mix(vec3(1.),clamp(bs[i].rgb*1.25+.12,0.,1.),o*.75);} }
  return a;
}
void main(){
  vec3 V=normalize(cameraPosition-vP); vec3 N=normalize(vN); if(uFade<.98&&dot(N,V)<0.) discard; // a faded part shows only its near side
  if(dot(N,V)<0.) N=normalize(N-V*dot(N,V)*1.02);
  vec3 lp=vL;
  if(uDissolve>0.){ float n=hash(floor(vL.xz*34.))*.45+hash(floor(vL.xz*90.+7.))*.25+.3*(vL.y*2.+.5); if(n<uDissolve*1.15-.08) discard; }
  vec3 col; 
  // printed marks
  float ink=0.; 
  if(uDecal.w>0.){ vec3 ln=vLN; vec2 q=vec2(-9.); bool on=false;
    if(uDecalPos.w>.5){ if(ln.y>.99){ q=vec2(lp.x,-lp.z); on=true; } }
    else { if(abs(ln.z)>.99){q=vec2(lp.x*sign(ln.z),lp.y);on=true;} else if(abs(ln.x)>.99&&uDecalPos.w>-.5){q=vec2(-lp.z*sign(ln.x),lp.y);on=true;} }
    vec2 uv=(q-uDecalPos.xy)/vec2(uDecalPos.z,uDecalPos.z*uDecal.w/uDecal.z); vec2 at=uDecal.xy+uv*uDecal.zw; vec2 dx=dFdx(at)*.8,dy=dFdy(at)*.8; vec2 inside=step(vec2(0.),uv)*step(uv,vec2(1.)); ink=textureGrad(tDecal,at,dx,dy).r*inside.x*inside.y*float(on); }
  if(uTick>0.&&abs(vLN.z)+abs(vLN.x)>.99){ // engraved scale along an edge
    float u=abs(vLN.z)>.99?lp.x:lp.z; float hh=bh[uId].y; float k=abs(fract(u*uTick+.5)-.5)/uTick; float mj=step(abs(fract(u*uTick/5.+.5)-.5)*5.,.5);
    float w=min(fwidth(u),.012); float ln=smoothstep(.0055+w*.6,.0055-w*.6,k)*step(hh*(mj>.5?-.12:.12),lp.y)*step(lp.y,hh*.40)*step(abs(u),.74); ink=max(ink,ln*.9); }
  if(uKeys.w>1.5&&vLN.y>.99&&lp.y<0.){ vec2 g2=lp.xz/.1; vec2 c2=floor(g2)+.5; float d=length(g2-c2); float w=fwidth(g2.x)+.02; ink=smoothstep(.20+w,.20-w,d)*step(max(abs(c2.x),abs(c2.y)),6.)*.55; }
  if(uTick<0.&&abs(vLN.z)+abs(vLN.x)>.99){ // graduated column
    float u=abs(vLN.z)>.99?lp.x*sign(vLN.z):-lp.z*sign(vLN.x); float k=abs(fract(lp.y*-uTick+.5)-.5)/-uTick; float mj=step(abs(fract(lp.y*-uTick/5.+.5)-.5)*5.,.5); float w=min(fwidth(lp.y),.01);
    ink=max(ink,smoothstep(.005+w*.6,.005-w*.6,k)*step(-.13,u)*step(u,mj>.5?.02:-.05)*step(abs(lp.y),bh[uId].y*.86)); }
  #ifdef METAL
    vec3 alb=uAlb; float rough=uRough;
    vec3 R=reflect(-V,N);
    vec3 tint; float ao=occl(vP,N,tint);
    float dark=1.;
    float lit=0.; vec3 VL=vec3(uYaw.x*V.x-uYaw.y*V.z,V.y,uYaw.y*V.x+uYaw.x*V.z); // the view as the part sees it
    if(uKeys.w>0.&&vLN.y>.9){ // keyboard: caps with rounded corners in a sunk well, and a trackpad
      vec2 q=(lp.xz-uKeys.xy)/uKeys.zw; float px=fwidth(lp.x)/uKeys.z*7.+.012;
      vec2 wq=abs(lp.xz-uKeys.xy)-uKeys.zw*1.03+.02; float well=length(max(wq,0.))-.02;
      if(well<.0){ vec2 g2=(q/1.0*.5+.5)*vec2(14.,5.); float row=floor(clamp(g2.y,0.,4.99)); float off=(row==1.?.5:row==2.?.25:row==3.?.75:0.); float x=g2.x+off; float id=floor(x); vec2 f=vec2(fract(x)-.5,fract(g2.y)-.5); vec2 hs=vec2(.41,.40);
        if(row>3.5&&g2.x>4.&&g2.x<10.){ f.x=g2.x-7.; hs.x=2.91; }
        vec2 e=abs(f)-hs+.13; float kd=length(max(e,0.))+min(max(e.x,e.y),0.)-.13; float cap=smoothstep(px,-px,kd); float rim=smoothstep(.11+px,.11-px,abs(kd+.06))*cap;
        dark=mix(.035,.105+.03*(.5-f.y),cap); lit+=rim*.05*step(f.y,-.1); dark=mix(1.,dark,smoothstep(.0,-.012,well)); }
      lit-=.10*smoothstep(.012,.0,abs(well));
      float hz=bh[uId].z,z0=uKeys.y+uKeys.w,tz=(z0+hz)*.5; vec2 th=vec2(uKeys.z*.36,(hz-z0)*.36); vec2 tq=abs(lp.xz-vec2(uKeys.x,tz))-th+.03; float td=length(max(tq,0.))+min(max(tq.x,tq.y),0.)-.03; float tw=fwidth(lp.x)*.8+.003; dark*=1.-.38*smoothstep(tw,.0,abs(td)); if(td<0.) dark*=.965;
    }
    else if(uKeys.w<0.&&abs(vLN.z)+abs(vLN.x)>.95){ // ventilation holes, with a lit wall behind the edge
      bool side=abs(vLN.z)<.9; float u=side?lp.z*-sign(vLN.x):lp.x*sign(vLN.z); vec3 vt=side?vec3(VL.z*-sign(vLN.x),VL.y,abs(VL.x)):vec3(VL.x*sign(vLN.z),VL.y,abs(VL.z));
      vec2 g2=vec2(u,lp.y-.02)/.082; float shift=mod(floor(g2.y),2.)*.5; g2.x+=shift; vec2 f=fract(g2)-.5; float w=fwidth(g2.x)*.8+.01; float inside_=step(abs((floor(g2.x)+.5-shift)*.082),uKeys.x)*step(abs(lp.y-.02),.0815); float in1=smoothstep(.31+w,.31-w,length(f))*inside_;
      vec2 back=f+vt.xy/max(vt.z,.25)*.42; float in2=smoothstep(.31+w*1.5,.31-w*1.5,length(back)); float wall=mix(.55,.10,smoothstep(-.3,.25,f.y));
      dark=mix(1.,mix(wall,.03,in2),in1); float lip=smoothstep(.37+w,.37-w,length(f))*(1.-in1)*inside_; lit+=lip*.10*smoothstep(.05,-.3,f.y)-lip*.10*smoothstep(-.05,.3,f.y); }
    vec3 irr=mix(uBg*.62,vec3(1.18),N.y*.5+.5)*mix(1.,.86,N.x*.5+.5);
    float f=pow(1.-clamp(dot(N,V),0.,1.),5.);
    vec3 spec=env(R,rough);
    vec3 F0=alb+(1.-alb)*f;
    col=(alb*irr*.42+F0*spec*.62)*ao*tint*dark+lit*ao;
    col=mix(col,uDecalCol.rgb,ink*uDecalCol.a);
    col=col*(1.+uGlow*.28)+uGlow*.035;
  #else
    float F=.055+.945*pow(1.-clamp(dot(N,V),0.,1.),5.);
    vec3 R=reflect(-V,N);
    vec3 refl=env(R,uRough);
    if(uN>1&&N.y<.7){ vec3 q=outside(uId,vP,R,1); refl=max(refl,vec3(0.))+0.; refl=mix(refl,q,.45); }
    vec3 d=refract(-V,N,1./1.49);
    vec3 body;
    if(uSeal<.995) body=inside(vP-N*.002,d); else body=vec3(0.);
    body*=mix(.70,1.16,smoothstep(-.75,.75,N.x*-.62+N.z*.18+N.y*.75)); // form light from the left and above
    if(uRough>.12){ float g=smoothstep(.12,.5,uRough); vec3 m=vec3(0.); m=bs[uId].rgb*(.62+.45*N.y); body=mix(body,m,g*.35); }
    if(uSeal>0.){ vec3 irr=mix(uBg*.5,vec3(1.2),N.y*.5+.5); vec3 cer=mix(bs[uId].rgb*.62,uChCol*0.+vec3(.03,.10,.85),uMode==1?uChA:0.)*irr; body=mix(body,cer,uSeal); }
    if(uMode==1){ float w=min(fwidth(seamD(lp.xz)),.01); float s=smoothstep(.007+w,.007-w*.5,seamD(lp.xz))*uCut*step(.5,abs(vLN.y)+abs(vLN.x)+abs(vLN.z)); body*=1.-s*.45; refl+=s*.6; }
    col=body*(1.-F)+refl*F;
    vec3 irr2=mix(vec3(.75),vec3(1.05),N.y*.5+.5);
    col=mix(col,uDecalCol.rgb*irr2,ink*uDecalCol.a);
    col+=uHot*(bs[uId].rgb*.22+.05)+uGlow*(bs[uId].rgb*.16+.045);
  #endif
  #ifndef METAL
  { float l=dot(col,vec3(.25,.65,.10)); col=max(mix(vec3(l),col,1.14),0.); col*=mix(.86,1.05,smoothstep(.0,.55,l)); }
  #endif
  col=tone(col);
  col+=(hash(gl_FragCoord.xy+17.)-.5)/255.*1.5;
  oC=vec4(col,1.)*uFade;
}`;

// light arriving at the studio floor through every slab: soft, and coloured by the resin
export const shadowFrag = HEAD + /* glsl */`
in vec2 vU; out vec4 oC;
uniform vec4 uFloor; uniform float uSamples; uniform vec2 uSeed;
${common}
void main(){
  vec3 P=vec3(uFloor.y+(vU.x*2.-1.)*uFloor.w,uFloor.x+.001,uFloor.z+(vU.y*2.-1.)*uFloor.w);
  vec3 A=vec3(0.); float W=0.; float n=uSamples;
  for(float i=0.;i<56.;i++){ if(i>=n) break;
    vec2 h=vec2(fract(i*.7548777+.31+uSeed.x),fract((i+.5)/n+uSeed.y));
    vec3 d; float w;
    if(mod(i,4.)<2.5){ d=normalize(vec3(-.55,1.5,-.55)+vec3((h.x*2.-1.)*.95,0.,(h.y*2.-1.)*.75)); w=1.; }
    else { float a=h.x*6.2832; float y=sqrt(mix(.04,.8,h.y)); float s=sqrt(1.-y*y); d=vec3(cos(a)*s,y,sin(a)*s); w=.9; }
    vec3 T=vec3(1.);
    for(int k=0;k<MAXB;k++){ if(k>=uN) break; vec3 o=toL(k,P); vec3 e=dirL(k,d); float tb=dot(o,e); if(dot(o,o)-tb*tb>dot(bh[k].xyz,bh[k].xyz)) continue;
      float a,b; vec3 nn; if(hitRB(o,e,bh[k].xyz,br[k],a,b,nn)&&b>.002){ if(bc[k].w>1.5) T=vec3(0.); else T*=exp(-(bc[k].rgb*.55+bs[k].w*.35)*(b-max(a,0.)))*.95; } }
    A+=T*w; W+=w;
  }
  oC=vec4(A/W,1.);
}`;
export const blurFrag = HEAD + /* glsl */`
in vec2 vU; out vec4 oC; uniform sampler2D tSrc; uniform float uBlur;
void main(){ vec3 s=vec3(0.); for(int i=0;i<16;i++){ float a=float(i)*2.39996,r=sqrt((float(i)+.5)/16.)*uBlur; s+=textureLod(tSrc,vU+vec2(cos(a),sin(a))*r,0.).rgb; } oC=vec4(s/16.,1.); }`;
// adding pictures up, and showing the sum
export const sumFrag = HEAD + `out vec4 oC; uniform sampler2D tSrc; uniform float uWeight;
void main(){ oC=texelFetch(tSrc,ivec2(gl_FragCoord.xy),0)*uWeight; }`;
export const quadVert = HEAD + `layout(location=0) in vec2 position; out vec2 vU; void main(){ vU=position.xy*.5+.5; gl_Position=vec4(position.xy,0.,1.); }`;

const floorBody = /* glsl */`
centroid in vec3 vP; centroid in vec3 vN; centroid in vec3 vL; centroid in vec3 vLN; out vec4 oC;
uniform float uFade; uniform float uGain;
${floorS}
float hash(vec2 p){ vec3 q=fract(vec3(p.xyx)*.1031); q+=dot(q,q.yzx+33.33); return fract((q.x+q.y)*q.z); }
void main(){
  float e=uFloor.w/uShadowPx; vec3 s=(floorT(vP.xz+vec2(e,e*.4))+floorT(vP.xz+vec2(-e*.4,e))+floorT(vP.xz+vec2(-e,-e*.4))+floorT(vP.xz+vec2(e*.4,-e)))*.25; s=clamp(s,0.,1.); s=pow(s,vec3(uGain)); 
  s=mix(s*12.92,1.055*pow(s,vec3(1./2.4))-.055,step(.0031308,s)); // multiply in display space
  vec2 ed=gl_FragCoord.xy/uRes.xy; float ef=mix(1.,smoothstep(0.,.2,ed.y),uRes.z)*mix(1.,smoothstep(0.,.07,min(ed.x,1.-ed.x)),uRes.w); s=1.-(1.-s)*uFade*ef; s+=(hash(gl_FragCoord.xy+9.)-.5)/200.*step(.001,1.-min(s.r,min(s.g,s.b)));
  s=clamp(s,0.,1.);
  float m=min(s.r,min(s.g,s.b));
  oC=vec4(uBgS*(s-m),1.-m);
}`.replace('uniform float uGain;','uniform float uGain; uniform vec3 uBgS; uniform vec4 uRes; uniform float uShadowPx;');
export const floorFrag = HEAD + floorBody;
export const resinFrag = HEAD + surface;
export const metalFrag = HEAD + '#define METAL 1\n' + surface;

// secrets leaving memory: small drops that rise and vanish
export const vapourVert = HEAD + /* glsl */`
uniform mat4 viewMatrix, projectionMatrix; uniform float uGone, uPx; uniform vec4 uAt;
layout(location=0) in vec4 seed; out float vA;
void main(){
  float k=clamp(uGone*1.7-seed.z*.7,0.,1.), y=k*(.5+seed.w*1.5);
  vec2 q=seed.xy*(1.+k*.18)+vec2(sin(y*4.+seed.w*9.),cos(y*3.+seed.z*8.))*.07*k;
  float c=cos(uAt.w),s=sin(uAt.w);
  vA=smoothstep(0.,.06,k)*(1.-smoothstep(.35,1.,k));
  gl_Position=projectionMatrix*viewMatrix*vec4(uAt.x+c*q.x+s*q.y,uAt.y+y,uAt.z-s*q.x+c*q.y,1.);
  gl_PointSize=uPx*(.035+.06*seed.w)*(1.-k*.5);
}`;
export const vapourFrag = HEAD + /* glsl */`
in float vA; out vec4 oC;
void main(){ vec2 q=gl_PointCoord*2.-1.; float f=smoothstep(1.,.75,length(q))*vA; oC=vec4(vec3(.80,.03,.16)*f,f); }`;
