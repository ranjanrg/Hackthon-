// demoweb.js - UI logic for ScamShield
// Works with your backend endpoints: /api/scan, /api/report, /api/reports

/* ---------- Utilities ---------- */
const API_BASE = ""; // same origin
const q = (s) => document.querySelector(s);
const qAll = (s) => document.querySelectorAll(s);

function showSection(id) {
  qAll('.page').forEach(p => p.style.display = 'none');
  const el = q(`#${id}`);
  if (el) el.style.display = 'block';
  qAll('.nav-link').forEach(a => a.classList.remove('active'));
  const nav = Array.from(qAll('.nav-link')).find(n => n.dataset.section === id || n.textContent.toLowerCase().includes(id));
  if (nav) nav.classList.add('active');
  // special: if switching to alerts/education load data
  if (id === 'alerts') loadAlerts();
  if (id === 'education') loadArticles();
  if (id === 'reports') fetchReports();
}

// language strings (minimal)
const strings = {
  en: {
    welcome: "Welcome to ScamShield",
    subtitle: "Your shield against phishing, fraud and cybercrime.",
    detector_title: "AI Phishing Analysis"
  },
  hi: { welcome: "ScamShield में आपका स्वागत है", subtitle: "फिशिंग, फ्रॉड और साइबर क्राइम से आपकी रक्षा।", detector_title: "एआई फ़िशिंग विश्लेषण" },
  kn: { welcome: "ScamShield ಗೆ ಸುಸ್ವಾಗತ", subtitle: "ಫಿಷಿಂಗ್, ಮೋಸ ಮತ್ತು ಸೈಬರ್ ಅಪರಾಧಗಳಿಗೆ ವಿರೋಧ", detector_title: "AI ಫಿಶಿಂಗ್ ವಿಶ್ಲೇಷಣೆ" },
  ta: { welcome: "ScamShield இல் வரவேற்கிறோம்", subtitle: "ஃபிஷிங், மோசடி மற்றும் சைபர் குற்றங்களை எதிர்க்கும் உங்கள் கவர்", detector_title: "ஏ ஐ பிஷிங் பகுப்பு" },
  te: { welcome: "ScamShieldకి స్వాగతం", subtitle: "ఫిషింగ్, మోసం మరియు సైబర్ నేరాల నుండి రక్షణ", detector_title: "AI ఫిషింగ్ విశ్లేషణ" }
};

function applyLang() {
  const lang = q('#langSelect').value || 'en';
  document.querySelectorAll('[data-i18n]').forEach(el=>{
    const key = el.getAttribute('data-i18n');
    if (key && strings[lang] && strings[lang][key]) el.innerText = strings[lang][key];
  });
  // small items
  const heading = strings[lang]?.welcome || strings.en.welcome;
  q('[data-i18n="welcome"]')?.innerText && (q('[data-i18n="welcome"]').innerText = strings[lang].welcome);
  q('[data-i18n="subtitle"]')?.innerText && (q('[data-i18n="subtitle"]').innerText = strings[lang].subtitle);
  q('[data-i18n="report_title"]')?.innerText && (q('[data-i18n="report_title"]').innerText = strings[lang].detector_title);
}

/* ---------- Overlay control ---------- */
const overlay = q('#suspiciousOverlay');
const overlayText = q('#overlayText');
function showOverlay(kind = 'suspicious', text = 'SUSPICIOUS', duration = 5500) {
  overlayText.innerText = text;
  overlay.classList.remove('overlay-danger', 'overlay-success');
  if (kind === 'safe') overlay.classList.add('overlay-success');
  else overlay.classList.add('overlay-danger');
  overlay.style.opacity = '1';
  // auto-hide
  setTimeout(()=> {
    overlay.style.opacity = '0';
  }, duration);
}

/* ---------- Scan logic ---------- */
const scanButton = q('#scanButton');
const phishingInput = q('#phishingInput');
const openButton = q('#openButton');
const openButtonInside = q('#openButtonInside');

async function callApiScan(text, timeout = 7000) {
  // Abortable fetch
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(API_BASE + '/api/scan', {
      method: 'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({text}), signal: controller.signal
    });
    clearTimeout(id);
    if (!res.ok) return { error: 'bad response' };
    return await res.json();
  } catch (err) {
    clearTimeout(id);
    return { error: err.message || String(err) };
  }
}

function containsUrl(text) {
  return !!text.match(/https?:\/\/[^\s]+/i);
}

function extractFirstUrl(text) {
  const m = text.match(/https?:\/\/[^\s]+/i);
  return m ? m[0] : null;
}

function formatReasons(reasons) {
  if (!reasons || !reasons.length) return ['No suspicious patterns detected'];
  return reasons;
}

async function performScan() {
  const text = phishingInput.value.trim();
  if (!text) { alert('Please paste a message or URL to scan.'); phishingInput.focus(); return; }

  // hide previous
  q('#scanReport').style.display = 'none';
  q('#scanReasons').innerHTML = '';
  q('#aiReasonBlock').style.display = 'none';
  q('#aiReason').innerText = '';

  // show spinner on button
  scanButton.disabled = true;
  scanButton.innerText = 'Analyzing...';

  const data = await callApiScan(text, 9000);

  scanButton.disabled = false;
  scanButton.innerText = '🔎 Scan';

  if (data.error) {
    // fallback: simple local heuristic if backend unreachable
    const local = localHeuristicScan(text);
    displayScanResult(local, text);
    return;
  }
  displayScanResult(data, text);
}

function localHeuristicScan(text) {
  // simple fallback heuristics
  const reasons = [];
  if (!text.startsWith('https')) reasons.push('Not using HTTPS');
  if (text.includes('@')) reasons.push("Contains '@' character");
  if (text.includes('-')) reasons.push("Contains '-' in URL");
  if (text.includes('?')) reasons.push("Contains query parameters");
  const url = containsUrl(text);
  const verdict = (reasons.length || url && text.length>80) ? 'malicious' : 'safe';
  return { verdict, score: (verdict==='malicious')?0.9:0.0, reasons, ai_reason: null };
}

function displayScanResult(data, inputText) {
  const report = q('#scanReport');
  const verdictEl = q('#scanVerdict');
  const scoreEl = q('#scanScore');
  const reasonsEl = q('#scanReasons');
  const aiBlock = q('#aiReasonBlock');
  const aiText = q('#aiReason');
  const riskNote = q('#riskNote');
  const openInline = q('#openButtonInside');

  const verdict = (data.verdict || '').toString().toLowerCase();

  // set colors + text
  let isMal = verdict === 'malicious' || verdict === 'suspicious';
  let isSafe = verdict === 'safe' || verdict === 'ok';

  // show scan report
  report.style.display = 'block';
  // verdict pill classes
  verdictEl.className = 'verdict-pill';
  if (isMal) { verdictEl.classList.add('malicious'); verdictEl.innerText = 'SUSPICIOUS'; }
  else { verdictEl.classList.add('safe'); verdictEl.innerText = 'SAFE'; }

  scoreEl.innerText = (typeof data.score === 'number') ? data.score.toFixed(3) : (data.score || 0);

  // reasons
  const reasons = formatReasons(data.reasons || []);
  reasonsEl.innerHTML = reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('');

  // ai reason
  if (data.ai_reason) {
    aiBlock.style.display = 'block';
    aiText.innerText = data.ai_reason;
  } else {
    aiBlock.style.display = 'none';
    aiText.innerText = '';
  }

  // show open button if URL present in input
  const urlFound = containsUrl(inputText);
  if (urlFound) {
    openButton.style.display = 'inline-block';
    openInline.style.display = 'inline-block';
  } else {
    openButton.style.display = 'none';
    openInline.style.display = 'none';
  }

  // risk note if suspicious
  if (isMal) {
    riskNote.style.display = 'block';
    riskNote.innerText = "It might be riskier. If you still want to proceed, use the Open button.";
    // overlay red
    showOverlay('suspicious', 'SUSPICIOUS', 6000);
    // make verdict pill clearly red
    verdictEl.classList.add('malicious');
  } else {
    riskNote.style.display = 'block';
    riskNote.innerText = "Safe to go! The content appears benign.";
    showOverlay('safe', 'SAFE TO GO!', 5000);
    verdictEl.classList.add('safe');
  }
}

/* ---------- Open safely / inline open ---------- */
openButton?.addEventListener('click', async () => {
  const text = phishingInput.value.trim();
  const firstUrl = extractFirstUrl(text);
  if (!firstUrl) { alert('No URL found in the text.'); return; }
  // re-scan URL before opening
  const res = await callApiScan(firstUrl, 7000);
  if (res.error) {
    if (!confirm('Network issue verifying link. Do you want to open it anyway?')) return;
    window.open(firstUrl, '_blank');
    return;
  }
  if (res.verdict === 'malicious' || res.verdict === 'suspicious') {
    if (!confirm('Link flagged suspicious. Open at your own risk?')) return;
  }
  window.open(firstUrl, '_blank');
});

openButtonInside?.addEventListener('click', () => {
  const text = phishingInput.value.trim();
  const url = extractFirstUrl(text);
  if (url) window.open(url, '_blank');
});

/* quick report button: report scanned text */
q('#reportQuick').addEventListener('click', async () => {
  const text = phishingInput.value.trim();
  if (!text) { alert('Please paste text to report.'); return; }
  const payload = { text, meta: { source: 'quick_web' } };
  const res = await fetch(API_BASE + '/api/report', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload) });
  const json = await res.json();
  if (json && json.ok) { alert('Reported and saved.'); fetchReports(); }
  else alert('Error reporting. Try again.');
});

/* ---------- Fraud form ---------- */
q('#fraudForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const payload = {
    text: `${q('#fraudType').value} on ${q('#fraudDate').value}: ${q('#fraudDetails').value}`,
    meta: { contact: q('#fraudContact').value || null }
  };
  try {
    const r = await fetch(API_BASE + '/api/report', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload) });
    const j = await r.json();
    if (j.ok) {
      q('#fraudMessage').innerText = '✅ Report submitted successfully!';
      q('#fraudForm').reset();
      fetchReports();
      setTimeout(()=> q('#fraudMessage').innerText = '', 4000);
    } else {
      q('#fraudMessage').innerText = 'Error submitting report';
    }
  } catch (err) {
    q('#fraudMessage').innerText = 'Network error';
  }
});

/* ---------- Reports list ---------- */
async function fetchReports() {
  try {
    const res = await fetch(API_BASE + '/api/reports');
    const data = await res.json();
    const box = q('#reportsBox');
    if (data.reports && data.reports.length) {
      box.innerText = data.reports.map(r => `${r.created} • ${r.verdict.toUpperCase()} • ${r.text}`).join('\n\n');
    } else box.innerText = 'No reports yet.';
  } catch (err) {
    q('#reportsBox').innerText = 'Unable to fetch reports.';
  }
}

/* ---------- Alerts (card style) ---------- */
const sampleAlerts = [
  { id:1, title:"Fake Bank OTP Scam", summary:"Fraudsters posing as bank sent OTP link via SMS to capture login details.", date:"2025-09-25", location:"Mumbai, India", tags:["phishing","bank"], img:"https://images.unsplash.com/photo-1556745753-b2904692b3cd?auto=format&fit=crop&w=800&q=60"},
  { id:2, title:"Investment Ponzi Texts", summary:"Promised high returns via an 'investment' link. Victims lost funds.", date:"2025-09-24", location:"Bengaluru, India", tags:["investment scam"], img:"https://images.unsplash.com/photo-1542744173-8e7e53415bb0?auto=format&fit=crop&w=800&q=60"},
  { id:3, title:"Fake Delivery Link", summary:"SMS asking to confirm parcel via a link that steals credentials.", date:"2025-09-23", location:"Delhi, India", tags:["phishing","delivery"], img:"https://images.unsplash.com/photo-1521791136064-7986c2920216?auto=format&fit=crop&w=800&q=60"},
  { id:4, title:"Job Fraud with Advance Fee", summary:"Job offer requests advance payment for 'verification', then disappears.", date:"2025-09-21", location:"Chennai, India", tags:["employment","fraud"], img:"https://images.unsplash.com/photo-1519389950473-47ba0277781c?auto=format&fit=crop&w=800&q=60"},
  { id:5, title:"Malware via Attachment", summary:"Email with invoice attachment installs malware when opened.", date:"2025-09-20", location:"Hyderabad, India", tags:["malware"], img:"https://images.unsplash.com/photo-1532619675605-7f3b6b2f4e76?auto=format&fit=crop&w=800&q=60"},
  { id:6, title:"Fake Loan Offer", summary:"Scammers offering quick loans after 'KYC' link steals data.", date:"2025-09-18", location:"Pune, India", tags:["loan fraud"], img:"https://images.unsplash.com/photo-1559526324-593bc073d938?auto=format&fit=crop&w=800&q=60"},
  { id:7, title:"Ransomware Attack on Local Shop", summary:"POS terminal infected, encrypted sales data.", date:"2025-09-16", location:"Kochi, India", tags:["ransomware"], img:"https://images.unsplash.com/photo-1581093458797-1b6f28a9d3d5?auto=format&fit=crop&w=800&q=60"},
  { id:8, title:"Social Media Giveaway Scam", summary:"Fake giveaway asks to share OTP for prize claim.", date:"2025-09-15", location:"Ahmedabad, India", tags:["social","phishing"], img:"https://images.unsplash.com/photo-1542744095-291d1f67b221?auto=format&fit=crop&w=800&q=60"},
  { id:9, title:"Card Skimming Holiday Fraud", summary:"Fake WiFi + skimming at tourist spot stole card data.", date:"2025-09-14", location:"Goa, India", tags:["card fraud"], img:"https://images.unsplash.com/photo-1507608869271-26647d0f1d5b?auto=format&fit=crop&w=800&q=60"},
  { id:10, title:"Identity Theft via Form", summary:"Phony government form collected PII and misused.", date:"2025-09-12", location:"Kolkata, India", tags:["identity theft"], img:"https://images.unsplash.com/photo-1522071820081-009f0129c71c?auto=format&fit=crop&w=800&q=60"},
  { id:11, title:"WhatsApp Scam Asking for Money", summary:"Scammer used family 'emergency' story to request funds.", date:"2025-09-10", location:"Jaipur, India", tags:["social","scam"], img:"https://images.unsplash.com/photo-1512446813555-9d148c8c9fbd?auto=format&fit=crop&w=800&q=60"},
  { id:12, title:"Fake Tech Support Call", summary:"Caller convinced user to install remote tool and stole credentials.", date:"2025-09-08", location:"Lucknow, India", tags:["tech support","fraud"], img:"https://images.unsplash.com/photo-1515378791036-0648a3ef77b2?auto=format&fit=crop&w=800&q=60"}
];

function loadAlerts() {
  const container = q('#alertsList'); container.innerHTML = '';
  sampleAlerts.forEach(a => {
    const card = document.createElement('div');
    card.className = 'alert-card';
    card.innerHTML = `<div class="alert-thumb" style="background-image:url('${a.img}')"></div>
      <div class="alert-body">
        <h4>${escapeHtml(a.title)}</h4>
        <div class="news-meta">${a.date} • ${escapeHtml(a.location)}</div>
        <p style="margin-top:8px">${escapeHtml(a.summary)}</p>
        <div class="alert-tags">${a.tags.map(t=>`<span class="tag">${escapeHtml(t)}</span>`).join('')}</div>
      </div>`;
    container.appendChild(card);
  });
}

/* ---------- Education articles ---------- */
const sampleArticles = [
  { slug:'understanding-phishing', title:'Understanding Phishing: Don\'t Get Hooked', img:'https://images.unsplash.com/photo-1508385082359-f7bd2f2b9d24?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('Phishing is a scam where attackers impersonate trusted institutions to steal your information. Learn to spot it...') },
  { slug:'malware-awareness', title:'Malware Awareness: Protect Your Device', img:'https://images.unsplash.com/photo-1581093588401-0d2e7b1b1558?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('Malware can sneak into your system via attachments, links, or downloads. Here is how to protect yourself...') },
  { slug:'safe-shopping', title:'Safe Online Shopping Tips', img:'https://images.unsplash.com/photo-1523275335684-37898b6baf30?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('When shopping online, always use secure sites (https), check reviews and avoid deals that look too good...') },
  { slug:'identity-theft', title:'Preventing Identity Theft', img:'https://images.unsplash.com/photo-1542744173-8e7e53415bb0?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('Identity theft happens when someone uses your personal information without permission. Steps to prevent...') },
  { slug:'email-security', title:'Email Security Basics', img:'https://images.unsplash.com/photo-1515378791036-0648a3ef77b2?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('Emails are a common vector for phishing and malware. Here are solid practices to follow...') },
  { slug:'social-scams', title:'Social Media Scams to Watch', img:'https://images.unsplash.com/photo-1520975918718-6b8eccd0a8dc?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('Scammers on social platforms create fake profiles and giveaways. Don’t share personal info...') },
  { slug:'ransomware', title:'Ransomware: What To Do', img:'https://images.unsplash.com/photo-1581092795362-9c9f4b5f9b2e?auto=format&fit=crop&w=800&q=60', content: generateLongArticle('Ransomware encrypts data and demands payment. Backups and safe habits can reduce risk...') },
];

function loadArticles() {
  const container = q('#educationCards'); container.innerHTML = '';
  sampleArticles.forEach(a => {
    const card = document.createElement('div'); card.className='article-card';
    card.innerHTML = `<img src="${a.img}" alt="${escapeHtml(a.title)}" /><div><h3>${escapeHtml(a.title)}</h3><p class="muted">${escapeHtml(a.content.substring(0,140))}...</p><div style="margin-top:8px"><button class="primary" data-slug="${a.slug}">Read Now</button></div></div>`;
    container.appendChild(card);
  });
  // attach event listeners
  container.querySelectorAll('button[data-slug]').forEach(btn=>{
    btn.addEventListener('click', ()=> openArticle(btn.dataset.slug));
  });
}

function openArticle(slug) {
  const article = sampleArticles.find(a => a.slug === slug);
  if (!article) return;
  q('#educationCards').style.display = 'none';
  q('#articleView').style.display = 'block';
  q('#articleContent').innerHTML = `<div class="article-content open-article"><h2>${escapeHtml(article.title)}</h2><img src="${article.img}" style="width:100%;height:auto;border-radius:8px;margin:10px 0;" /><div>${article.content}</div></div>`;
}
q('#backToArticles').addEventListener('click', ()=>{
  q('#articleView').style.display = 'none';
  q('#educationCards').style.display = 'grid';
});

/* ---------- Small helpers ---------- */
function escapeHtml(s){ return String(s || '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function generateLongArticle(short){
  // create long fake educational content (multiple paragraphs) from summary
  const p = short;
  return `<p>${escapeHtml(p)}</p>` + 
    `<p>${escapeHtml('Spot phishing signs such as generic greetings, spelling errors, suspicious links, and urgent requests. Verify sender address and avoid clicking unknown links.')}</p>` +
    `<p>${escapeHtml('Use two-factor authentication (2FA) whenever possible and keep software updated. Backup important files and avoid sharing passwords or OTPs.')}</p>` +
    `<p>${escapeHtml('If you suspect a message is malicious, do not reply; report it via the reporting section in this app.')}</p>`;
}

/* ---------- local heuristic fallback in case backend times out ---------- */
function fallbackDisplay(local, originalText) { displayScanResult(local, originalText); }

/* ---------- Mock initial data population ---------- */
function populateInitial() {
  // news list sample
  const news = [
    {title:'Banks warn of new OTP phishing wave', date:'2025-09-28'},
    {title:'Fake loan apps stealing KYC data', date:'2025-09-26'},
    {title:'Ransomware hits small retailers', date:'2025-09-24'}
  ];
  const list = q('#newsList'); list.innerHTML = '';
  news.forEach(n => {
    const li = document.createElement('li'); li.className='news-item';
    li.innerHTML = `<div style="flex:1"><h4>${escapeHtml(n.title)}</h4><div class="news-meta">${escapeHtml(n.date)}</div></div>`;
    list.appendChild(li);
  });
}

/* ---------- Event wiring & init ---------- */
window.addEventListener('DOMContentLoaded', () => {
  // nav links
  qAll('.nav-link').forEach(a => {
    a.addEventListener('click', (e) => {
      const target = a.dataset.section || a.textContent.trim().toLowerCase();
      showSection(a.dataset.section);
    });
  });

  // language
  q('#langSelect').addEventListener('change', applyLang);
  applyLang();

  // button wiring
  scanButton.addEventListener('click', performScan);
  q('#scanButton').addEventListener('keydown', (e)=> e.key === 'Enter' && performScan());

  // quick load
  populateInitial();
  loadArticles();
});

// initial load of alerts if you want on visit
function loadAlertsOnStart(){ loadAlerts(); }
loadAlertsOnStart();
