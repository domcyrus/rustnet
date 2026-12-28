const $ = s => document.querySelector(s), all = s => [...document.querySelectorAll(s)];
const paths = {
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2C6 7 6 17 12 22C18 17 18 7 12 2',
  menu:'M3 6h18M3 12h18M3 18h18',chevron:'M5 9l7 7 7-7',close:'M5 5l14 14M5 19 19 5',
  terminal:'M4 5l7 7-7 7M13 19h8',play:'M6 4Q6 2.5 7.6 3.6l12 7.5q1.4.9 0 1.8l-12 7.5Q6 21.5 6 20Z',
  expand:'M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5',copy:'M9 9h12v12H9zM15 6V3H3v12h3',zoom:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6M7 10h6M10 7v6',
  pulse:'M1 12h5l3-9 5 18 3-9h6',layers:'M12 2 2 7l10 5 10-5ZM2 12l10 5 10-5M2 17l10 5 10-5',shield:'M12 2 3.5 5v6q.2 7 8.5 11 8.3-4 8.5-11V5ZM8 12l3 3 5-6',
  github:'M12 .5C5.6.5.4 5.7.4 12.1c0 5.1 3.3 9.5 7.9 11 .6.1.8-.3.8-.6v-2.2c-3.2.7-3.9-1.4-3.9-1.4-.5-1.3-1.3-1.7-1.3-1.7-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.7 1.3 3.4 1 .1-.8.4-1.3.7-1.6-2.6-.3-5.3-1.3-5.3-5.8 0-1.2.4-2.3 1.2-3.1-.1-.3-.5-1.5.1-3.1 0 0 1-.3 3.2 1.2a11.5 11.5 0 0 1 5.8 0C17.1 4.8 18 5.1 18 5.1c.7 1.6.3 2.8.1 3.1.8.8 1.2 1.9 1.2 3.1 0 4.5-2.7 5.5-5.3 5.8.4.3.8 1.1.8 2.2v3.2c0 .3.2.7.8.6a11.6 11.6 0 0 0 8-11C23.6 5.7 18.4.5 12 .5Z',
  apple:'M17 0c.2 2.7-2.2 5.3-4.9 5.2C12 2.7 14.4.2 17 0ZM21.8 17.1c-.6 2-3 6.4-5.3 6.4-1.4 0-2.2-1-4.2-1-1.8 0-2.9 1-4.2 1-2.6 0-6.1-6-6.1-11.2 0-4.3 2.8-6.9 6.2-6.9 1.7 0 3 1.1 4.2 1.1 1 0 2.8-1.2 4.8-1.2 1.7 0 3.4.8 4.4 2.3-4.1 2.7-3.5 7.7.2 9.5Z',
  windows:'M1 2H11V12H1ZM12 2H22V12H12ZM1 13H11V23H1ZM12 13H22V23H12Z',
  linux:'M8 8C7-1 17-1 16 8q1 3 3 5l1 5 2 2-5 2-2-2H9l-2 2-5-2 2-2 1-5ZM10 6h.2M14 6h.2M10 9l2-1 2 1-2 1ZM7 18q0-3 2-6M17 18q0-3-2-6',
  bsd:'M4 10Q1 6 2 2q4 1 6 3M16 5q3-3 6-3 0 5-2 8M18 9q-4-8-12-1c-7 7 1 17 9 13q7-3 5-10M5 11q3-6 8-4'
};
all('[data-icon]').forEach(el=>{
  const name=el.dataset.icon,fill=['github','windows','apple'].includes(name);
  el.innerHTML='<svg aria-hidden="true" viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round" '+(fill?'fill="currentColor"':'fill="none" stroke="currentColor" stroke-width="1.85"')+'><path d="'+paths[name]+'"/></svg>';
});
function surface(canvas){
  const w=canvas.offsetWidth,h=canvas.offsetHeight,d=Math.min(devicePixelRatio,2);
  canvas.width=w*d;canvas.height=h*d;
  const ctx=canvas.getContext('2d');ctx.scale(d,d);return {w,h,ctx};
}
function random(seed){return ()=>((seed=Math.imul(1664525,seed)+1013904223>>>0)/4294967296)}
function drawWaves(){
 const {w,h,ctx:c}=surface($('#waves')),r=random(8),mobile=w<700;
 for(let side=0;side<2;side++){
  c.save();if(side){c.translate(w,0);c.scale(-1,1)}
  const hue=side?213:157,base=mobile?307:290;
  const halo=c.createRadialGradient(w*.08,base+32,4,w*.08,base+32,Math.min(w*.35,335));
  halo.addColorStop(0,'hsla('+hue+',98%,49%,.115)');halo.addColorStop(1,'transparent');
  c.fillStyle=halo;c.fillRect(0,0,w*.5,h);
  for(let n=0;n<w*.46;n++){
    let x=r()*w*.46,y=28+r()*495;
    c.fillStyle='hsla('+hue+',95%,73%,'+(r()**3*.65*(1-x/(w*.46)))+')';
    c.fillRect(x,y,r()*1.5+.55,1.5);
  }
  const span=mobile?w*.42:Math.min(880,w*.51);
  c.globalCompositeOperation='lighter';
  for(let j=0;j<50;j++){
    let z=j/49;
    for(let x=0;x<span;x+=mobile?3.8:5){
     let t=x/span;
     let y=base+121*t+Math.sin(t*8.6-1.65+z*2.3+side*.33)*(55+25*z)+Math.sin(t*15+z*1.65+side*1.5)*17+95*(z-.5);
     if(mobile)y=base+35+(y-base)*.56;
     let opacity=(.18+.46*Math.pow(Math.sin(z*7),2)+.18*Math.cos(t*16+z*6))*Math.min(1,(1-t)**1.7*2);
     if(mobile)opacity*=.67;
     let radius=(.7+.54*Math.sin(z*12+t*3)**2)*(1-.4*t);
     c.fillStyle='hsla('+(hue+(side?6:-5)*z)+',95%,60%,'+Math.max(0,opacity)+')';
     c.beginPath();c.arc(x,y,radius,0,2*Math.PI);c.fill();
    }
  }
  c.restore();
 }
}
new ResizeObserver(drawWaves).observe($('#waves'));
const screens=['Overview','Details','Activity','Graph','Health & Host'];
const images=['overview','details','activity','graph','health-host'];
let view=0;
screens.forEach((name,i)=>{
 const btn=document.createElement('button');
 btn.textContent=i===4?'Health':name;
 btn.setAttribute('aria-label',name);
 btn.onclick=()=>setView(i);
 $('#tabs').append(btn);
});
function setView(i){
 view=i;
 all('#tabs button').forEach((b,j)=>b.setAttribute('aria-pressed',j===i));
 $('#shot img').src=images[i]+'.png';
 $('#shot img').alt='RustNet '+screens[i];
 // Details shows an extra selection marker after Overview in the actual terminal.
 $('#tabs').classList.toggle('with-marker', i===1);
}
const modal=$('#media'),video=$('video'),picture=$('#picture'),zoom=$('#zoom');
function setZoom(enabled){
 picture.classList.toggle('zoom',enabled);
 zoom.setAttribute('aria-pressed',enabled);
 picture.scrollTo(0,0);
}
function display(demo){
 picture.hidden=zoom.hidden=demo;
 video.hidden=!demo;
 $('#mediaTitle').textContent=demo?'RustNet · '+tr('watch'):'RustNet · '+screens[view];
 if(!demo){
  $('#picture img').src=images[view]+'.png';
  $('#picture img').alt='RustNet '+screens[view];
 }
 modal.showModal();
 if(demo){video.currentTime=0;video.play().catch(()=>{});}
 else setZoom(window.matchMedia('(max-width: 800px)').matches);
}
$('#shot').onclick=$('.expand').onclick=()=>display(false);
$('#play').onclick=()=>display(true);$('#close').onclick=()=>modal.close();
zoom.onclick=()=>setZoom(!picture.classList.contains('zoom'));
modal.onclose=()=>video.pause();modal.onclick=e=>{if(e.target===modal)modal.close()};
function menu(open){$('#menu').setAttribute('aria-expanded',open);$('#nav').classList.toggle('open',open)}
$('#menu').onclick=()=>menu(!$('#nav').classList.contains('open'));
$('nav').onclick=()=>menu(false);document.addEventListener('keydown',e=>{if(e.key==='Escape')menu(false)});
const methods={
 Linux:{'Ubuntu / Linux Mint':'sudo add-apt-repository ppa:domcyrus/rustnet\nsudo apt update && sudo apt install rustnet','Arch Linux':'sudo pacman -S rustnet','Fedora 43+':'sudo dnf copr enable domcyrus/rustnet\nsudo dnf install rustnet','Alpine edge/community':'apk add rustnet','Void Linux':'sudo xbps-install -S rustnet','Nix':'nix-shell -p rustnet','Homebrew':'brew install rustnet','Cargo':'cargo install rustnet-monitor'},
 macOS:{Homebrew:'brew install rustnet',Cargo:'cargo install rustnet-monitor'},
 Windows:{WinGet:'winget install --id domcyrus.RustNet --exact --source winget',Scoop:'scoop install rustnet',Chocolatey:'choco install rustnet'},
 FreeBSD:{}
};
let os='Linux';
const manager=$('#manager');
Object.keys(methods).forEach(name=>{const b=document.createElement('button');b.textContent=name;b.onclick=()=>choose(name);$('#platform').append(b)});
all('[data-os]').forEach(a=>a.onclick=()=>choose(a.dataset.os));
function choose(name){
 os=name;all('.switch button').forEach(b=>b.setAttribute('aria-pressed',b.textContent===os));
 const binary=os==='FreeBSD';$('#package').hidden=$('.command').hidden=binary;$('#freebsd').hidden=!binary;
 manager.replaceChildren(...Object.keys(methods[name]).map(k=>new Option(k,k)));
 refresh();
}
function refresh(){
 $('#feedback').textContent='';$('pre').textContent=methods[os][manager.value]||'';
 $('#notice').innerHTML=tr(os)+(manager.value==='Ubuntu / Linux Mint'?' Ubuntu 22.04+ / Linux Mint 21+.':'');
}
manager.onchange=refresh;
$('#copy').onclick=async()=>{
 try{await navigator.clipboard.writeText($('pre').textContent);$('#feedback').textContent=tr('copied')}
 catch{const range=document.createRange();range.selectNodeContents($('pre'));getSelection().removeAllRanges();getSelection().addRange(range);$('#feedback').textContent=tr('manual')}
};
const words={
 en:{...Object.fromEntries(all('[data-t]').map(el=>[el.dataset.t,el.textContent])),Linux:'Packet capture requires Linux capabilities or sudo.',macOS:'Run sudo rustnet for process information via PKTAP.',Windows:'Install <a href="https://npcap.com/">Npcap</a> for packet capture.',FreeBSD:'Use the FreeBSD build and follow the installation guide to set up capture permissions.',copied:'Copied',manual:'Command selected. Copy it from your device.'},
 'zh-CN':{features:'功能',installation:'安装',docs:'文档',headline:'你的网络，',taglineEnd:'尽在终端。',intro:'RustNet 是一款用 Rust 编写的开源跨平台网络监控工具。实时查看哪些进程正在连接哪些地址。',install:'安装 RustNet',watch:'观看演示',platforms:'支持平台',featuresTitle:'从流量峰值找到对应的进程',connect:'追踪连接',connectBody:'按进程分组，或按端口、主机名、容器过滤连接。选中一行即可查看 DNS、TLS、SSH 和 QUIC 详情。',health:'排查请求失败的原因',healthBody:'在「健康与主机」中查看 TCP 重置、未完成的握手和 DNS 超时，即使短连接已经结束。',security:'在本地处理数据',securityBody:'无需账号，不收集遥测数据，也不主动探测网络。默认使用系统配置的解析器进行反向 DNS 查询。可使用以下参数关闭查询：',installDesc:'选择平台，查看安装说明。',release:'最新版本',manager:'软件包管理器',guide:'完整安装指南',sec:'安全',issues:'问题反馈',freebsd:'下载 FreeBSD 版本',Linux:'抓包需要 Linux 权能或 sudo 权限。',macOS:'运行 sudo rustnet 通过 PKTAP 获取进程信息。',Windows:'抓包需要安装 <a href="https://npcap.com/">Npcap</a>。',FreeBSD:'请下载 FreeBSD 版本，并按照安装指南设置抓包权限。',copied:'已复制',manual:'已选中命令，请手动复制。'},
 ja:{features:'機能',installation:'インストール',docs:'使い方',headline:'ネットワークを、',taglineEnd:'ターミナルで。',intro:'RustNet は Rust 製のオープンソースのネットワーク監視ツールです。複数の OS に対応し、各プロセスの接続先をリアルタイムで確認できます。',install:'インストール',watch:'デモを見る',platforms:'対応 OS',featuresTitle:'通信量の急増から原因のプロセスを特定',connect:'接続をたどる',connectBody:'接続をプロセスごとにまとめ、ポートやホスト名、コンテナで絞り込めます。行を開くと DNS、TLS、SSH、QUIC の詳細がわかります。',health:'通信の失敗を調べる',healthBody:'短い接続が終了した後も、Health & Host で TCP リセットや未完了のハンドシェイク、DNS タイムアウトを確認できます。',security:'手元の端末で処理',securityBody:'アカウント不要。テレメトリーの送信や能動的なプローブは行いません。標準では設定済みのリゾルバーで DNS 逆引きを行います。無効にするには次のオプションを指定してください。',installDesc:'お使いの OS を選んでください。',release:'最新リリース',manager:'パッケージ管理',guide:'インストールガイド',sec:'セキュリティ',issues:'課題',freebsd:'FreeBSD 版をダウンロード',Linux:'パケットキャプチャには Linux ケーパビリティまたは sudo が必要です。',macOS:'PKTAP でプロセス情報を得るには sudo rustnet を実行します。',Windows:'キャプチャには <a href="https://npcap.com/">Npcap</a> が必要です。',FreeBSD:'FreeBSD 版を入手し、インストールガイドに従って権限を設定してください。',copied:'コピーしました',manual:'選択したコマンドをコピーしてください。'}
};
const tr=k=>words[document.documentElement.lang][k];
function updateHeading(lang) {
 const lead = $('[data-t="headline"]'), end = $('[data-t="taglineEnd"]');
 document.title = 'RustNet · ' + lead.textContent + (lang==='en'?' ':'') + end.textContent;
 $('meta[name="description"]').content = tr('intro');
 function accent(part, text, color) {
  const mark = document.createElement('span');
  mark.className = color;
  mark.textContent = text;
  const [before,after] = part.textContent.split(text);
  part.replaceChildren(before,mark,after);
 }
 const [network,terminal] = {en:['network','terminal'],'zh-CN':['网络','终端'],ja:['ネットワーク','ターミナル']}[lang];
 accent(lead,network,'emerald');
 accent(end,terminal,'cyan');
}
function localize(){
 const lang=$('#language').value;
 document.documentElement.lang=lang;$('#code').textContent={en:'EN',ja:'JA','zh-CN':'简中'}[lang];
 all('[data-t]').forEach(el=>el.textContent=tr(el.dataset.t));
 updateHeading(lang);
 const base='https://github.com/domcyrus/rustnet/blob/main/';
 $('.docs').href=base+'USAGE'+(lang==='en'?'':'.'+lang)+'.md';
 $('#guide').href=base+(lang==='zh-CN'?'INSTALL.zh-CN.md':'INSTALL.md');
 setView(view);refresh();
}
$('#language').onchange=localize;
choose(/Macintosh/.test(navigator.userAgent)?'macOS':/Windows/.test(navigator.userAgent)?'Windows':'Linux');
localize();
