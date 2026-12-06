import struct,math
for stem in ['ffn_down_in','ffn_down']:
 def read(kind):
  p=f'evidence/deep2_first_divergence_20261118/ffn_replay/ffn.{kind}.blk5.{stem}.f32'; b=open(p,'rb').read(); return struct.unpack('<%df'%(len(b)//4),b)
 a,b=read('gpu'),read('cpu'); ds=[abs(x-y) for x,y in zip(a,b)]; dot=sum(x*y for x,y in zip(a,b)); na=math.sqrt(sum(x*x for x in a)); nb=math.sqrt(sum(x*x for x in b)); wi=max(range(len(ds)),key=lambda i:ds[i]); print(stem,'max',max(ds),'rms',math.sqrt(sum(d*d for d in ds)/len(ds)),'cos',dot/(na*nb),'worst',wi)
