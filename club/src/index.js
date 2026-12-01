// 알콩이 부모님 클럽: 회원 가입 · 로그인 · 탈퇴 (Cloudflare Workers + D1)
// 화면: /  (소개 + 가입/로그인)   /privacy (개인정보처리방침)
// API : POST /api/signup · /api/login · /api/logout · /api/delete   GET /api/me · /api/stats
// 비밀번호는 PBKDF2(SHA-256, 10만 번)로만 저장하고, 로그인 표(token)는 해시만 저장해요.
const APP_URL = 'https://huraimuni.github.io/Dino/';
const ORIGINS = ['https://huraimuni.github.io', 'https://club.ddakal.kr', 'http://localhost:8765', 'http://127.0.0.1:8765'];
const SESSION_DAYS = 365;
const AGES = ['', '2살 이하', '3살', '4살', '5살', '6살', '7살 이상'];

const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async t => hex(await crypto.subtle.digest('SHA-256', enc.encode(t)));
async function pbkdf2(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, key, 256));
}
const same = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
const now = () => new Date().toISOString();

function cors(req) {
  const o = req.headers.get('Origin') || '';
  return ORIGINS.includes(o) ? { 'Access-Control-Allow-Origin': o, 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,Authorization', 'Vary': 'Origin' } : {};
}
const json = (req, data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors(req) } });
const fail = (req, msg, status = 400) => json(req, { ok: false, msg }, status);

async function newSession(env, id) {
  const token = rand(32);
  await env.DB.prepare('insert into sessions (token_hash, member_id, expires) values (?,?,?)').bind(await sha(token), id, Date.now() + SESSION_DAYS * 864e5).run();
  return token;
}
async function who(env, req) {
  const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  if (!/^[0-9a-f]{64}$/.test(t)) return null;
  return await env.DB.prepare('select m.id, m.nick, m.email from sessions s join members m on m.id = s.member_id where s.token_hash = ? and s.expires > ?').bind(await sha(t), Date.now()).first();
}
async function body(req) { try { return await req.json(); } catch (e) { return {}; } }

async function api(req, env, path) {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(req) });
  if (path === '/api/stats') { const r = await env.DB.prepare('select count(*) n from members').first(); return json(req, { ok: true, members: r.n }); }
  if (path === '/api/me') { const m = await who(env, req); return m ? json(req, { ok: true, nick: m.nick }) : fail(req, '로그인이 필요해요.', 401); }
  if (req.method !== 'POST') return fail(req, '잘못된 요청이에요.', 405);
  const b = await body(req);
  const email = String(b.email || '').trim().toLowerCase(), pw = String(b.password || '');
  if (path === '/api/signup') {
    const nick = String(b.nick || '').trim(), age = AGES.includes(b.age) ? b.age : '', src = String(b.src || '').slice(0, 40);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) return fail(req, '이메일 주소를 확인해 주세요.');
    if (pw.length < 8 || pw.length > 100) return fail(req, '비밀번호는 8자 이상으로 해 주세요.');
    if (!nick || nick.length > 12) return fail(req, '별명은 1~12자로 적어 주세요.');
    if (!b.adult) return fail(req, '부모님(만 14세 이상)만 가입할 수 있어요.');
    if (!b.agree) return fail(req, '개인정보 수집·이용에 동의해 주세요.');
    if (await env.DB.prepare('select 1 from members where email = ?').bind(email).first()) return fail(req, '이미 가입한 이메일이에요. 로그인해 주세요.', 409);
    const salt = rand(16), hash = await pbkdf2(pw, salt), t = now();
    const r = await env.DB.prepare('insert into members (email, nick, age, pw, salt, news, src, created_at, last_at) values (?,?,?,?,?,?,?,?,?)').bind(email, nick, age, hash, salt, b.news ? 1 : 0, src, t, t).run();
    return json(req, { ok: true, nick, token: await newSession(env, r.meta.last_row_id) });
  }
  if (path === '/api/login') {
    const m = await env.DB.prepare('select * from members where email = ?').bind(email).first();
    if (!m) return fail(req, '이메일 또는 비밀번호가 맞지 않아요.', 401);
    if (m.lock_until > Date.now()) return fail(req, '여러 번 틀려서 10분 동안 잠겼어요. 잠시 뒤 다시 해 주세요.', 429);
    if (!same(await pbkdf2(pw, m.salt), m.pw)) {
      const f = m.fails + 1;
      await env.DB.prepare('update members set fails = ?, lock_until = ? where id = ?').bind(f >= 5 ? 0 : f, f >= 5 ? Date.now() + 600000 : 0, m.id).run();
      return fail(req, '이메일 또는 비밀번호가 맞지 않아요.', 401);
    }
    await env.DB.prepare('update members set fails = 0, lock_until = 0, last_at = ? where id = ?').bind(now(), m.id).run();
    return json(req, { ok: true, nick: m.nick, token: await newSession(env, m.id) });
  }
  if (path === '/api/logout') {
    const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (/^[0-9a-f]{64}$/.test(t)) await env.DB.prepare('delete from sessions where token_hash = ?').bind(await sha(t)).run();
    return json(req, { ok: true });
  }
  if (path === '/api/delete') {   // 회원 탈퇴: 비밀번호를 한 번 더 받고 정보를 바로 지워요
    const m = await who(env, req); if (!m) return fail(req, '로그인이 필요해요.', 401);
    const row = await env.DB.prepare('select pw, salt from members where id = ?').bind(m.id).first();
    if (!same(await pbkdf2(pw, row.salt), row.pw)) return fail(req, '비밀번호가 맞지 않아요.', 401);
    await env.DB.batch([env.DB.prepare('delete from sessions where member_id = ?').bind(m.id), env.DB.prepare('delete from members where id = ?').bind(m.id)]);
    return json(req, { ok: true });
  }
  return fail(req, '없는 주소예요.', 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname.startsWith('/api/')) return await api(req, env, url.pathname);
      if (url.pathname === '/privacy') return html(PRIVACY);
      if (url.pathname === '/' || url.pathname === '/join') return html(HOME);
      return Response.redirect(url.origin + '/', 302);
    } catch (e) {
      return url.pathname.startsWith('/api/') ? fail(req, '잠시 문제가 생겼어요. 다시 해 주세요.', 500) : new Response('잠시 문제가 생겼어요.', { status: 500 });
    }
  }
};
const html = t => new Response(t, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'strict-origin-when-cross-origin' } });

const STYLE = `*{box-sizing:border-box}body{margin:0;font-family:'Pretendard','Apple SD Gothic Neo','Malgun Gothic',sans-serif;background:linear-gradient(#bfe6ff,#fff7e6 60%,#e6f6dc);color:#33293d;min-height:100vh}
main{max-width:560px;margin:0 auto;padding:28px 18px 40px}h1{font-size:28px;margin:6px 0 4px}h2{font-size:19px;margin:22px 0 8px}p{line-height:1.6}
.card{background:#fff;border-radius:22px;padding:20px;box-shadow:0 6px 0 rgba(40,30,60,.08),0 12px 28px rgba(40,30,60,.08);margin-top:16px}
.why{display:grid;gap:8px;margin:12px 0 0;padding:0;list-style:none}.why li{background:#fff7e0;border-radius:14px;padding:10px 14px}
.tabs{display:flex;gap:6px;margin-bottom:12px}.tabs button{flex:1;border:none;border-radius:999px;padding:10px;font:inherit;font-size:16px;background:#f1ebe2;cursor:pointer}.tabs button.on{background:#ff8a4c;color:#fff}
label{display:block;font-size:14px;margin:10px 0 4px;color:#5f5470}input,select{width:100%;font:inherit;font-size:16px;padding:12px 14px;border-radius:14px;border:2px solid #eadfce;background:#fff}
.chk{display:flex;gap:8px;align-items:flex-start;font-size:14px;margin:8px 0;color:#33293d}.chk input{width:20px;height:20px;flex:none;margin-top:1px}
.go{width:100%;border:none;border-radius:999px;background:#ff8a4c;color:#fff;font:inherit;font-size:19px;padding:14px;margin-top:14px;cursor:pointer}.go:disabled{opacity:.6}
.err{color:#d6453b;font-size:14px;min-height:18px;margin:8px 0 0}.soft{background:#f1ebe2;color:#33293d}a{color:#e2702f}small{color:#7a6f86}
.big{display:block;text-align:center;text-decoration:none;border-radius:999px;background:#5fb36a;color:#fff;font-size:19px;padding:14px;margin-top:12px}.count{font-size:15px;color:#5f5470}`;

const HOME = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>알콩이 영어 탐험 · 부모님 클럽</title><meta name="description" content="아이와 3D 섬을 걸으며 배우는 영어. 교재 10권 탐험 100편. 부모님 회원 가입.">
<meta property="og:title" content="알콩이 영어 탐험 · 부모님 클럽"><meta property="og:description" content="2~7살 아이와 3D 섬을 걸으며 영어를 만나요. 교재 10권 · 탐험 100편">
<style>${STYLE}</style></head><body><main>
<small>딱알 영어 탐험</small><h1>알콩이 부모님 클럽</h1>
<p>영어를 외우게 하지 않아요. 아이가 알콩이와 3D 섬을 걸어 다니며 단어를 직접 만나고, 듣고, 따라 말해요.</p>
<ul class="why"><li><b>교재 10권 · 탐험 100편</b> 2~7살 단계별</li><li><b>회원은 모든 편이 열려요</b> 가입 전에는 1권과 각 권 첫 편을 맛볼 수 있어요</li><li><b>새 교재 소식</b>을 가장 먼저 받아요</li></ul>
<p class="count" id="count"></p>
<div class="card" id="box">
 <div class="tabs"><button type="button" id="tJoin" class="on">회원 가입</button><button type="button" id="tLogin">로그인</button></div>
 <form id="f" autocomplete="on">
  <label for="email">이메일</label><input id="email" type="email" autocomplete="email" required>
  <label for="pw">비밀번호 <small>(8자 이상)</small></label><input id="pw" type="password" autocomplete="new-password" minlength="8" required>
  <div id="joinOnly">
   <label for="nick">별명 <small>(예: 공룡맘)</small></label><input id="nick" maxlength="12">
   <label for="age">아이 나이 <small>(선택 · 맞는 교재를 추천해요)</small></label><select id="age"><option value="">고르지 않음</option>${AGES.slice(1).map(a => `<option>${a}</option>`).join('')}</select>
   <label class="chk"><input type="checkbox" id="adult"> 저는 아이의 부모님(보호자)이고 만 14세 이상이에요 <b>(필수)</b></label>
   <label class="chk"><input type="checkbox" id="agree"> <span><a href="/privacy" target="_blank">개인정보 수집·이용</a>에 동의해요 <b>(필수)</b></span></label>
   <label class="chk"><input type="checkbox" id="news"> 새 교재·이벤트 소식을 이메일로 받을게요 (선택)</label>
  </div>
  <p class="err" id="err"></p><button class="go" id="go">가입하고 모든 편 열기</button>
 </form>
</div>
<p><small><a href="/privacy">개인정보처리방침</a> · 딱알 솔루션</small></p>
</main><script>
const APP=${JSON.stringify(APP_URL)}, $=i=>document.getElementById(i), ref=new URLSearchParams(location.search).get('ref')||'site';
let mode='join';
fetch('/api/stats').then(r=>r.json()).then(d=>{ if(d.members>=10) $('count').textContent='벌써 '+d.members+'명의 부모님이 함께하고 있어요.'; }).catch(()=>{});
function setMode(m){ mode=m; $('tJoin').classList.toggle('on',m==='join'); $('tLogin').classList.toggle('on',m==='login'); $('joinOnly').hidden=m!=='join'; $('go').textContent=m==='join'?'가입하고 모든 편 열기':'로그인'; $('pw').autocomplete=m==='join'?'new-password':'current-password'; $('err').textContent=''; }
$('tJoin').onclick=()=>setMode('join'); $('tLogin').onclick=()=>setMode('login');
function done(d){ localStorage.setItem('clubToken',d.token); localStorage.setItem('clubNick',d.nick);
  $('box').innerHTML='<h2>'+d.nick.replace(/[<>&]/g,'')+'님, 환영해요!</h2><p>이제 교재 10권 · 탐험 100편이 모두 열려요.</p><a class="big" href="'+APP+'#club='+d.token+'">알콩이 영어 탐험 시작하기</a><p><small>다른 기기에서는 앱 안의 [로그인]으로 같은 이메일을 쓰면 돼요.</small></p>'; }
$('f').onsubmit=async e=>{ e.preventDefault(); const b={email:$('email').value,password:$('pw').value};
  if(mode==='join') Object.assign(b,{nick:$('nick').value,age:$('age').value,adult:$('adult').checked,agree:$('agree').checked,news:$('news').checked,src:ref});
  $('go').disabled=true; $('err').textContent='';
  try{ const r=await fetch('/api/'+(mode==='join'?'signup':'login'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}); const d=await r.json();
    if(d.ok) done(d); else $('err').textContent=d.msg; }catch(x){ $('err').textContent='인터넷 연결을 확인해 주세요.'; }
  $('go').disabled=false; };
</script></body></html>`;

const PRIVACY = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>개인정보처리방침 · 알콩이 부모님 클럽</title><style>${STYLE}</style></head><body><main>
<h1>개인정보처리방침</h1><p><small>시행일 2026년 12월 2일 · 딱알 솔루션</small></p>
<div class="card">
<h2>1. 모으는 정보</h2><p>이메일, 비밀번호(되돌릴 수 없게 암호화해 저장), 별명, 아이 연령대(선택), 소식 받기 동의 여부. <b>아이의 이름·사진·생일·목소리는 받지 않아요.</b> 학습 기록은 각 기기의 브라우저에만 저장되고 서버로 보내지 않아요.</p>
<h2>2. 쓰는 곳</h2><p>회원 확인과 교재 열기, 동의한 분께 새 교재·이벤트 소식 보내기.</p>
<h2>3. 보관 기간</h2><p>탈퇴하면 바로 지워요. 2년 동안 로그인이 없으면 알린 뒤 지워요.</p>
<h2>4. 다른 곳에 주는 정보</h2><p>제3자에게 주거나 팔지 않아요. 서버는 Cloudflare(미국 등 해외 데이터센터)를 쓰며, 저장과 보관만 맡겨요.</p>
<h2>5. 가입할 수 있는 사람</h2><p>아이의 부모님(보호자)으로 만 14세 이상만 가입할 수 있어요.</p>
<h2>6. 탈퇴와 열람</h2><p>앱 안의 [회원] 화면에서 바로 탈퇴할 수 있어요. 정보 열람·고침·지움 요청은 아래로 연락해 주세요.</p>
<h2>7. 책임자</h2><p>딱알 솔루션 · 대표 양문희 · 사업자등록번호 798-17-02137 · 연락처 010-4443-1700</p>
</div><p><a href="/">← 부모님 클럽</a></p></main></body></html>`;
