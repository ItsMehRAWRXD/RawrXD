const fs=require('fs');
function f(p){return new Float32Array(fs.readFileSync(p).buffer.slice(fs.readFileSync(p).byteOffset));}
const ref=f(process.argv[2]);
function m(a,b){let mx=0,se=0,d=0,aa=0,bb=0,ai=0,bi=0;for(let i=0;i<a.length;i++){let x=a[i],y=b[i],e=Math.abs(x-y);if(e>mx)mx=e,se+=e*e,d+=x*y,aa+=x*x,bb+=y*y;if(x> a[ai])ai=i;if(y>b[bi])bi=i;} return {max:mx,rms:Math.sqrt(se/a.length),cos:d/Math.sqrt(aa*bb),argA:ai,argB:bi};}
for(const k of ['cpu','gpu'])for(let p=0;p<2;p++){let a=f(`${process.argv[3]}/deep2_${k}/d2_logits_pos${p}.bin`), b=ref.subarray(p*248320,(p+1)*248320); console.log(k,p,m(a,b));}
