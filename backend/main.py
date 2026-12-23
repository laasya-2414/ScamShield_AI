from __future__ import annotations
import io, json, os, re, shutil, sqlite3, sys, tempfile, uuid, hashlib, secrets, socket, ssl, urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, Form, HTTPException, UploadFile, File, Header
from fastapi.responses import HTMLResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

ROOT=Path(__file__).resolve().parent.parent
def load_local_env():
 env=ROOT/'.env'
 if not env.is_file(): return
 for line in env.read_text(encoding='utf-8').splitlines():
  line=line.strip()
  if not line or line.startswith('#') or '=' not in line: continue
  key,value=line.split('=',1); value=value.strip().strip('"').strip("'")
  os.environ.setdefault(key.strip(),value)
load_local_env()
if str(ROOT) not in sys.path:
 sys.path.insert(0, str(ROOT))
try:
 from backend import ai
except ModuleNotFoundError:
 import ai
def _resolve_db_path()->Path:
 configured=os.getenv('DATABASE_PATH','').strip()
 tmp_db=Path(tempfile.gettempdir())/'scamshield.db'
 if os.getenv('VERCEL'):
  if not configured or not Path(configured).is_absolute():
   return tmp_db
  return Path(configured)
 return Path(configured) if configured else (ROOT/'backend'/'scamshield.db')
DB=_resolve_db_path()
app=FastAPI(title='ScamShield_AI API',version='1.0.0')
_origins=[o for o in [os.getenv('FRONTEND_ORIGIN','http://localhost:8000'),*(f'https://{os.getenv(k)}' for k in ('VERCEL_URL','VERCEL_PROJECT_PRODUCTION_URL') if os.getenv(k))] if o]
app.add_middleware(CORSMiddleware,allow_origins=_origins,allow_methods=['*'],allow_headers=['*'])
def now(): return datetime.now(timezone.utc).isoformat()
def db():
 DB.parent.mkdir(parents=True, exist_ok=True)
 c=sqlite3.connect(DB, timeout=10.0); c.row_factory=sqlite3.Row; return c
def _init_schema(c:sqlite3.Connection):
 c.executescript('''CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,full_name TEXT,email TEXT UNIQUE,password_hash TEXT,preferred_language TEXT DEFAULT 'English',created_at TEXT,updated_at TEXT);
 CREATE TABLE IF NOT EXISTS analysis_reports(id TEXT PRIMARY KEY,user_id TEXT,input_type TEXT,original_text TEXT,extracted_text TEXT,file_name TEXT,risk_score INTEGER,risk_level TEXT,summary TEXT,detected_red_flags TEXT,verification_steps TEXT,recommended_actions TEXT,analysis_mode TEXT,created_at TEXT);
 CREATE TABLE IF NOT EXISTS chat_sessions(id TEXT PRIMARY KEY,user_id TEXT,title TEXT,language TEXT,created_at TEXT,updated_at TEXT);
 CREATE TABLE IF NOT EXISTS chat_messages(id TEXT PRIMARY KEY,session_id TEXT,user_id TEXT,role TEXT,content TEXT,language TEXT,created_at TEXT);
 CREATE TABLE IF NOT EXISTS educational_lessons(id TEXT PRIMARY KEY,slug TEXT UNIQUE,category TEXT,order_index INTEGER,title TEXT,summary TEXT,content_markdown TEXT,examples TEXT,warning_signs TEXT,prevention_tips TEXT,estimated_minutes INTEGER,created_at TEXT);
 CREATE TABLE IF NOT EXISTS quiz_questions(id TEXT PRIMARY KEY,lesson_id TEXT,question_text TEXT,options TEXT,correct_option_index INTEGER,explanation TEXT,order_index INTEGER);
 CREATE TABLE IF NOT EXISTS quiz_attempts(id TEXT PRIMARY KEY,user_id TEXT,lesson_id TEXT,score INTEGER,total_questions INTEGER,percentage INTEGER,answers TEXT,completed_at TEXT);
 CREATE TABLE IF NOT EXISTS user_learning_progress(id TEXT PRIMARY KEY,user_id TEXT,lesson_id TEXT,status TEXT,best_quiz_score INTEGER,completed_at TEXT,UNIQUE(user_id,lesson_id));
 CREATE TABLE IF NOT EXISTS platform_verifications(id TEXT PRIMARY KEY,user_id TEXT,platform_name TEXT,submitted_url TEXT,extracted_domain TEXT,registration_number TEXT,https_valid INTEGER,tls_details TEXT,status TEXT,risk_indicators TEXT,verification_sources TEXT,recommended_steps TEXT,created_at TEXT);
 CREATE TABLE IF NOT EXISTS activity(id TEXT PRIMARY KEY,user_id TEXT,kind TEXT,title TEXT,detail TEXT,created_at TEXT);
 CREATE TABLE IF NOT EXISTS auth_sessions(token TEXT PRIMARY KEY,user_id TEXT,created_at TEXT);
 CREATE INDEX IF NOT EXISTS report_user_time ON analysis_reports(user_id,created_at); CREATE INDEX IF NOT EXISTS activity_user_time ON activity(user_id,created_at);
 '''); c.commit()
 if not c.execute('select 1 from profiles limit 1').fetchone():
  uid='demo-user'; c.execute('insert or ignore into profiles values(?,?,?,?,?,?,?)',(uid,'Alex Morgan','alex@example.com',hashlib.sha256(b'demo').hexdigest(),'English',now(),now())); c.execute('insert or ignore into auth_sessions values(?,?,?)',('demo-token',uid,now()))
 c.commit()
def init():
 global DB
 try:
  c=db()
  try: _init_schema(c)
  finally: c.close()
 except (sqlite3.OperationalError, OSError):
  fallback=Path(tempfile.gettempdir())/'scamshield.db'
  if DB==fallback: raise
  DB=fallback
  c=db()
  try: _init_schema(c)
  finally: c.close()
init()
def current_user(authorization: Optional[str]):
 token=(authorization or '').removeprefix('Bearer ').strip(); c=db(); row=c.execute('select user_id from auth_sessions where token=?',(token,)).fetchone(); c.close()
 if not row: raise HTTPException(401,'Sign in to save this information.')
 return row['user_id']
SUPPORTED_LANGUAGES=('English','Kannada','Hindi','Telugu','Tamil','Malayalam')
_LANG_LOOKUP={l.lower():l for l in SUPPORTED_LANGUAGES}
TESSERACT_LANGS={'English':'eng','Kannada':'kan+eng','Hindi':'hin+eng','Telugu':'tel+eng','Tamil':'tam+eng','Malayalam':'mal+eng'}
def normalize_language(language:Optional[str])->str:
 if not language: return 'English'
 return _LANG_LOOKUP.get(language.strip().lower(),'English')
class Analyze(BaseModel): text:str=Field(min_length=3,max_length=20000); language:str='English'
class Register(BaseModel): name:str; email:str; password:str
class Login(BaseModel): email:str; password:str
class Verify(BaseModel): name:str=''; url:str; registration_id:str=''
class Chat(BaseModel): message:str; session_id:Optional[str]=None; language:str='English'
class ProfilePatch(BaseModel): full_name:Optional[str]=None; preferred_language:Optional[str]=None
_INDIC_SCAM_CHECKS=[
 ('Urgency & scarcity',('आज ही','तुरंत','अंतिम मौका','अभी भुगतान','जल्दी करें','सीमित समय','aaj hi','turant','jaldi','ಈಗಲೇ','ಇಂದೇ','ಕೊನೆಯ ಅವಕಾಶ','ತಕ್ಷಣ','ಬೇಗ','bega','koodale','వెంటనే','ఈరోజే','చివరి అవకాశం','తక్షణమే','ventane','உடனே','இன்றே','கடைசி வாய்ப்பு','விரைவில்','udane','ഉടൻ','ഇന്ന് തന്നെ','അവസാന അവസരം','വേഗം','udan')),
 ('Guaranteed returns',('गारंटी','गारंटीड','निश्चित रिटर्न','बिना जोखिम','पक्का मुनाफा','दोगुना','pakka','bina jokhim','ಪಕ್ಕಾ ಲಾಭ','ಖಚಿತ ಲಾಭ','ಗ್ಯಾರಂಟಿ','ಡಬಲ್','pakka labha','హామీ','ఖచ్చితమైన లాభం','గారంటీ','డబుల్','உறுதியான லாபம்','உத்தரவாதம்','உறுதி','இரட்டிப்பு','ഉറപ്പായ ലാഭം','ഗ്യാരണ്ടി','ഇരട്ടി')),
 ('Credential harvesting',('ओटीपी','पासवर्ड','पिन','ओटीपी भेजें','सीवीवी','स्क्रीन शेयर','ಒಟಿಪಿ','ಪಾಸ್‌ವರ್ಡ್','ಪಿನ್','ಸಿವಿವಿ','ಓಟಿಪಿ','ఓటీపీ','పాస్‌వర్డ్','పిన్','సివివి','ఓటిపి','ஓடிபி','கடவுச்சொல்','பின்','சிவிவி','ഒടിപി','പാസ്‌വേഡ്','പിൻ','സിവിവി')),
 ('Payment pressure',('यूपीआई','पैसे भेजें','जमा करें','भुगतान','रकम','खाता','paise bhejo','jama karein','ಹಣ ಕಳುಹಿಸಿ','ಠೇವಣಿ','ಯುಪಿಐ','ಪಾವತಿ','hana kalisi','డబ్బు పంపండి','డిపాజిట్','యూపీఐ','చెల్లింపు','dabbu pampandi','பணம் அனுப்ப','வைப்பு','யூபிஐ','கட்டணம்','panam anuppunga','പണം അയയ്ക്കുക','നിക്ഷേപം','യുപിഐ','പണമടയ്ക്കുക')),
 ('Unregistered advice',('गुप्त टिप','पक्का टिप','फर्जी','नकली','ಒಳಗಿನ ಮಾಹಿತಿ','ನಕಲಿ','రహస్య చిట్కా','నకిలీ','ரகசிய குறிப்பு','போலி','രഹസ്യ ടിപ്പ്','വ്യാജ')),
 ('Regulator impersonation',('सेबी','आरबीआई','बैंक अधिकारी','पुलिस','ಸೆಬಿ','ಆರ್‌ಬಿಐ','ಬ್ಯಾಂಕ್ ಅಧಿಕಾರಿ','ಪೊಲೀಸ್','సెబీ','ఆర్బీఐ','బ్యాంక్ అధికారి','పోలీసు','செபி','ஆர்பிஐ','வங்கி அதிகாரி','காவல்துறை','സെബി','ആർബിഐ','ബാങ്ക് ഉദ്യോഗസ്ഥൻ','പോലീസ്')),
 ('Private-channel pressure',('टेलीग्राम','व्हाट्सऐप','वीआईपी ग्रुप','ಟೆಲಿಗ್ರಾಂ','ವಾಟ್ಸಾಪ್','ವಿಐಪಿ ಗ್ರೂಪ್','టెలిగ్రామ్','వాట్సాప్','విఐపి గ్రూప్','டெலிகிராம்','வாட்ஸ்அப்','விஐபி குழு','ടെലിഗ്രാം','വാട്ട്സാപ്പ്','വിഐപി ഗ്രൂപ്പ്')),
]
_INDIC_FALLBACK_SUMMARY={
 'Kannada':'{n} ಎಚ್ಚರಿಕೆ ಮಾದರಿಗಳು ಕಂಡುಬಂದಿವೆ. ಇದು ನಿಯಮ-ಆಧಾರಿತ ಪ್ರಾಥಮಿಕ ಮೌಲ್ಯಮಾಪನವಾಗಿದೆ, ವಂಚನೆ ಅಥವಾ ವಿಶ್ವಾಸಾರ್ಹತೆಯ ಅಂತಿಮ ತೀರ್ಮಾನವಲ್ಲ.',
 'Hindi':'{n} चेतावनी पैटर्न पाए गए। यह नियम-आधारित प्रारंभिक मूल्यांकन है, धोखाधड़ी या वैधता का अंतिम निर्णय नहीं है।',
 'Telugu':'{n} హెచ్చరిక నమూనాలు గుర్తించబడ్డాయి. ఇది నియమ ఆధారిత ప్రాథమిక అంచనా మాత్రమే, మోసం లేదా నిజాయితీపై తుది నిర్ణయం కాదు.',
 'Tamil':'{n} எச்சரிக்கை வடிவங்கள் கண்டறியப்பட்டன. இது விதி அடிப்படையிலான ஆரம்ப மதிப்பீடு மட்டுமே, மோசடி அல்லது நம்பகத்தன்மையின் இறுதி முடிவு அல்ல.',
 'Malayalam':'{n} മുന്നറിയിപ്പ് പാറ്റേണുകൾ കണ്ടെത്തി. ഇത് നിയമം അടിസ്ഥാനമാക്കിയ പ്രാഥമിക വിലയിരുത്തലാണ്, തട്ടിപ്പോ വിശ്വാസ്യതയോ സംബന്ധിച്ച അന്തിമ തീരുമാനമല്ല.',
}
_LOCAL_VERIFICATION_STEPS={
 'Kannada':['ಅಧಿಕೃತ SEBI ಮಧ್ಯವರ್ತಿಗಳ ಪಟ್ಟಿಯಲ್ಲಿ ಸಂಸ್ಥೆಯನ್ನು ಹುಡುಕಿ; ಕಳುಹಿಸಿದವರು ನೀಡಿದ ಲಿಂಕ್‌ಗಳನ್ನು ಬಳಸಬೇಡಿ.','ಬ್ಯಾಂಕ್ ಅಥವಾ ಬ್ರೋಕರ್‌ನ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿರುವ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ ಪರಿಶೀಲಿಸಿ.'],
 'Hindi':['आधिकारिक SEBI मध्यस्थ निर्देशिका में संस्था की जाँच करें; भेजने वाले के लिंक का उपयोग न करें।','अपने बैंक या ब्रोकर की आधिकारिक वेबसाइट पर दिए गए नंबर से संपर्क करें।'],
 'Telugu':['అధికారిక SEBI మధ్యవర్తుల డైరెక్టరీలో సంస్థను శోధించండి; పంపినవారు ఇచ్చిన లింక్‌లను ఉపయోగించవద్దు.','మీ బ్యాంక్ లేదా బ్రోకర్ అధికారిక వెబ్‌సైట్‌లోని నంబర్ ద్వారా సంప్రదించండి.'],
 'Tamil':['அதிகாரப்பூர்வ SEBI இடைத்தரகர் பட்டியலில் நிறுவனத்தைச் சரிபார்க்கவும்; அனுப்புநர் கொடுத்த இணைப்புகளைப் பயன்படுத்தாதீர்கள்.','உங்கள் வங்கி அல்லது தரகரின் அதிகாரப்பூர்வ இணையதளத்தில் உள்ள எண்ணை அழைத்து உறுதிப்படுத்தவும்.'],
 'Malayalam':['ഔദ്യോഗിക SEBI ഇന്റർമീഡിയറി ഡയറക്ടറിയിൽ സ്ഥാപനത്തെ പരിശോധിക്കുക; അയച്ചയാൾ നൽകിയ ലിങ്കുകൾ ഉപയോഗിക്കരുത്.','നിങ്ങളുടെ ബാങ്കിന്റെയോ ബ്രോക്കറുടെയോ ഔദ്യോഗിക വെബ്‌സൈറ്റിലെ നമ്പറിൽ വിളിച്ച് സ്ഥിരീകരിക്കുക.'],
 'English':['Search the entity on the official SEBI intermediary directory; do not use links supplied by the sender.','Contact your bank or broker using a number from its official website.'],
}
_LOCAL_RECOMMENDED_ACTIONS={
 'Kannada':['OTP, PIN, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ರಿಮೋಟ್ ಆಕ್ಸೆಸ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.','ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸುವವರೆಗೆ ಹಣ ವರ್ಗಾಯಿಸಬೇಡಿ.','ಸಂದೇಶಗಳು ಮತ್ತು ವಹಿವಾಟಿನ ವಿವರಗಳನ್ನು ಸುರಕ್ಷಿತವಾಗಿ ಉಳಿಸಿ.'],
 'Hindi':['OTP, PIN, पासवर्ड या रिमोट एक्सेस साझा न करें।','स्वतंत्र रूप से सत्यापित किए बिना पैसे ट्रांसफर न करें।','संदेशों और लेन-देन के विवरण सुरक्षित रखें।'],
 'Telugu':['OTP, PIN, పాస్‌వర్డ్ లేదా రిమోట్ యాక్సెస్ పంచుకోవద్దు.','స్వతంత్రంగా ధృవీకరించే వరకు డబ్బు పంపవద్దు.','సందేశాలు మరియు లావాదేవీ వివరాలను భద్రపరచండి.'],
 'Tamil':['OTP, PIN, கடவுச்சொல் அல்லது ரிமோட் அணுகலைப் பகிர வேண்டாம்.','சுயாதீனமாகச் சரிபார்க்கும் வரை பணம் அனுப்ப வேண்டாம்.','செய்திகள் மற்றும் பரிவர்த்தனை விவரங்களைப் பாதுகாத்து வைக்கவும்.'],
 'Malayalam':['OTP, PIN, പാസ്‌വേഡ് അല്ലെങ്കിൽ റിമോട്ട് ആക്‌സസ് പങ്കിടരുത്.','സ്വതന്ത്രമായി സ്ഥിരീകരിക്കുന്നത് വരെ പണം അയയ്ക്കരുത്.','സന്ദേശങ്ങളും ഇടപാട് വിവരങ്ങളും സൂക്ഷിച്ചുവെക്കുക.'],
 'English':['Do not share OTPs, PINs, passwords, or remote access.','Do not transfer money until independently verified.','Preserve messages and transaction references.'],
}
_LOCAL_LIMITATIONS={
 'Kannada':'AI/ನಿಯಮ ಆಧಾರಿತ ವಿಶ್ಲೇಷಣೆಯು ಪ್ರಾಥಮಿಕ ಅಪಾಯದ ಮೌಲ್ಯಮಾಪನ ಮಾತ್ರ, ವಂಚನೆ ಅಥವಾ ಕಾನೂನುಬದ್ಧತೆಯ ಅಂತಿಮ ತೀರ್ಮಾನವಲ್ಲ.',
 'Hindi':'यह प्रारंभिक जोखिम मूल्यांकन है, धोखाधड़ी या वैधता का अंतिम निर्णय नहीं है।',
 'Telugu':'ఇది ప్రాథమిక ప్రమాద అంచనా మాత్రమే, మోసం లేదా చట్టబద్ధతపై తుది నిర్ణయం కాదు.',
 'Tamil':'இது ஆரம்ப ஆபத்து மதிப்பீடு மட்டுமே, மோசடி அல்லது சட்டபூர்வமானதா என்பதற்கான இறுதி முடிவு அல்ல.',
 'Malayalam':'ഇത് പ്രാഥമിക അപകടസാധ്യതാ വിലയിരുത്തൽ മാത്രമാണ്, തട്ടിപ്പോ നിയമസാധുതയോ സംബന്ധിച്ച അന്തിമ തീരുമാനമല്ല.',
 'English':'AI-generated analysis is an initial risk assessment, not a definitive determination of fraud or legitimacy.',
}
_LOCAL_FLAG_EXPLANATION={
 'Kannada':'ಈ ಮಾದರಿಯು ಹೂಡಿಕೆದಾರರನ್ನು ಒತ್ತಡಕ್ಕೆ ಒಳಪಡಿಸಲು ಅಥವಾ ತಪ್ಪುದಾರಿಗೆಳೆಯಲು ಸಾಮಾನ್ಯವಾಗಿ ಬಳಸಲಾಗುತ್ತದೆ.',
 'Hindi':'यह पैटर्न निवेशकों पर दबाव डालने या उन्हें गुमराह करने के लिए आमतौर पर उपयोग किया जाता है।',
 'Telugu':'పెట్టుబడిదారులపై ఒత్తిడి తీసుకురావడానికి లేదా తప్పుదారి పట్టించడానికి ఈ నమూనాను సాధారణంగా ఉపయోగిస్తారు.',
 'Tamil':'முதலீட்டாளர்களை அழுத்தத்திற்கு உள்ளாக்க அல்லது தவறாக வழிநடத்த இந்த முறை பொதுவாகப் பயன்படுத்தப்படுகிறது.',
 'Malayalam':'നിക്ഷേപകരെ സമ്മർദ്ദത്തിലാക്കാനോ തെറ്റിദ്ധരിപ്പിക്കാനോ ഈ രീതി സാധാരണയായി ഉപയോഗിക്കുന്നു.',
}
_LOCAL_INVEST_DISCLAIMER={
 'Kannada':' ನಾನು ನಿರ್ದಿಷ್ಟ ಶೇರುಗಳು, ಫಂಡ್‌ಗಳು ಅಥವಾ ಕ್ರಿಪ್ಟೋ ಆಸ್ತಿಗಳನ್ನು ಶಿಫಾರಸು ಮಾಡಲಾರೆ.',
 'Hindi':' मैं किसी विशेष स्टॉक, फंड या क्रिप्टो संपत्ति की सिफारिश नहीं कर सकता।',
 'Telugu':' నేను ప్రత్యేకమైన షేర్లు, ఫండ్‌లు లేదా క్రిప్టో ఆస్తులను సిఫారసు చేయలేను.',
 'Tamil':' குறிப்பிட்ட பங்குகள், நிதிகள் அல்லது கிரிப்டோ சொத்துக்களை நான் பரிந்துரைக்க முடியாது.',
 'Malayalam':' പ്രത്യേക ഓഹരികളോ ഫണ്ടുകളോ ക്രിപ്റ്റോ ആസ്തികളോ എനിക്ക് ശുപാർശ ചെയ്യാനാവില്ല.',
 'English':' I cannot recommend specific stocks, funds, or crypto assets.',
}
def assess(text,language='English'):
  lang=normalize_language(language)
  checks=[('Urgency & scarcity',r'\b(today|today only|act now|limited time|urgent|last chance|within \d+ hours|pay now)\b'),('Guaranteed returns',r'\b(guaranteed|risk.free|fixed returns?|\d{2,}%\s*(daily|weekly|monthly|in \d+ days))\b'),('Credential harvesting',r'\b(otp|cvv|pin|password|screen share|anydesk|remote access)\b'),('Payment pressure',r'\b(upi|crypto|wallet|transfer|deposit|personal account)\b'),('Unregistered advice',r'\b(insider tip|secret tip|sure shot|exclusive signal)\b'),('Regulator impersonation',r'\b(sebi|rbi|regulator|bank official)\b'),('Suspicious links',r'https?://[^\s]+|\b(bit\.ly|tinyurl|t\.me)\b'),('Private-channel pressure',r'\b(whatsapp|telegram|private group|vip group)\b'),('Emotional manipulation',r'\b(don.t miss|fomo|wealth guaranteed|financial freedom)\b'),('Template anomalies',r'\b(congratulations winner|dear customer|claim your bonus)\b')]
  weights={'Urgency & scarcity':18,'Guaranteed returns':24,'Credential harvesting':25,'Payment pressure':15}
  explanations={'Urgency & scarcity':'Pressure to act quickly limits independent checks.','Guaranteed returns':'Investments carry risk; high fixed returns are a major warning sign.','Credential harvesting':'Never share authentication secrets or allow remote access.','Suspicious links':'Open links only after checking the official domain independently.'}
  flags=[]; seen=set(); score=5
  for cat,pat in checks:
   m=re.search(pat,text,re.I)
   if m:
    seen.add(cat); score+=weights.get(cat,13)
    expl=_LOCAL_FLAG_EXPLANATION.get(lang) or explanations.get(cat,'This pattern is commonly used to pressure or mislead investors.')
    flags.append({'phrase':m.group(0),'category':cat,'explanation':expl})
  for cat,phrases in _INDIC_SCAM_CHECKS:
   if cat in seen: continue
   lowered=text.lower()
   hit=next((p for p in phrases if p in text or p in lowered),None)
   if hit:
    seen.add(cat); score+=weights.get(cat,13)
    expl=_LOCAL_FLAG_EXPLANATION.get(lang) or explanations.get(cat,'This pattern is commonly used to pressure or mislead investors.')
    flags.append({'phrase':hit,'category':cat,'explanation':expl})
  score=min(100,score); level='LOW' if score<25 else 'MEDIUM' if score<50 else 'HIGH' if score<75 else 'CRITICAL'
  summary=_INDIC_FALLBACK_SUMMARY.get(lang,'{n} warning pattern(s) detected. This is a rule-based initial assessment, not a determination of fraud or legitimacy.').format(n=len(flags))
  return {'risk_score':score,'risk_level':level,'summary':summary,'detected_red_flags':flags,'verification_steps':_LOCAL_VERIFICATION_STEPS.get(lang,_LOCAL_VERIFICATION_STEPS['English']),'recommended_actions':_LOCAL_RECOMMENDED_ACTIONS.get(lang,_LOCAL_RECOMMENDED_ACTIONS['English']),'limitations':_LOCAL_LIMITATIONS.get(lang,_LOCAL_LIMITATIONS['English']),'analysis_mode':'Deterministic heuristic (Groq key missing)'}
async def analyze_safely(text,language='English'):
 lang=normalize_language(language)
 if ai.is_configured():
  try: return await ai.analyze_with_groq(text,lang)
  except Exception: return {**assess(text,lang),'analysis_mode':'Deterministic heuristic (Groq unavailable; fallback used)'}
 return assess(text,lang)
def activity(user,kind,title,detail=''):
 c=db(); c.execute('insert into activity values(?,?,?,?,?,?)',(str(uuid.uuid4()),user,kind,title,detail,now())); c.commit(); c.close()
@app.get('/api/v1/health')
def health():
 ocr_status='Local Tesseract OCR active' if shutil.which('tesseract') else 'Browser OCR (Tesseract.js) active; server Tesseract not installed'
 return {'status':'ok','database':'available','database_engine':'SQLite local development (configure Supabase/PostgreSQL for deployment)','ocr':ocr_status,'groq':ai.status(),'groq_model':ai.MODEL,'registry':'not connected; verification is never confirmed'}
@app.post('/api/v1/auth/register')
def register(v:Register):
 c=db(); uid=str(uuid.uuid4()); tok=secrets.token_urlsafe(32)
 try: c.execute('insert into profiles values(?,?,?,?,?,?,?)',(uid,v.name,v.email,hashlib.sha256(v.password.encode()).hexdigest(),'English',now(),now())); c.execute('insert into auth_sessions values(?,?,?)',(tok,uid,now())); c.commit()
 except sqlite3.IntegrityError: c.close(); raise HTTPException(409,'Email is already registered.')
 c.close(); return {'token':tok,'user':{'id':uid,'name':v.name,'email':v.email}}
@app.post('/api/v1/auth/login')
def login(v:Login):
 c=db(); p=c.execute('select * from profiles where email=? and password_hash=?',(v.email,hashlib.sha256(v.password.encode()).hexdigest())).fetchone()
 if not p: c.close(); raise HTTPException(401,'Email or password is incorrect.')
 tok=secrets.token_urlsafe(32); c.execute('insert into auth_sessions values(?,?,?)',(tok,p['id'],now())); c.commit(); c.close(); return {'token':tok,'user':{'id':p['id'],'name':p['full_name'],'email':p['email']}}
@app.post('/api/v1/auth/logout')
def logout(authorization:Optional[str]=Header(None)):
 c=db(); c.execute('delete from auth_sessions where token=?',((authorization or '').removeprefix('Bearer '),)); c.commit(); c.close(); return {'ok':True}
@app.get('/api/v1/profile')
def profile(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); p=c.execute('select id,full_name,email,preferred_language,created_at from profiles where id=?',(u,)).fetchone(); c.close(); return dict(p)
@app.delete('/api/v1/profile')
def delete_profile(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); c.execute('delete from profiles where id=?',(u,)); c.execute('delete from auth_sessions where user_id=?',(u,)); c.commit(); c.close(); return {'ok':True}
@app.patch('/api/v1/profile')
def patch_profile(v:ProfilePatch,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db();
 if v.full_name: c.execute('update profiles set full_name=?,updated_at=? where id=?',(v.full_name,now(),u))
 if v.preferred_language:
  lang=normalize_language(v.preferred_language)
  c.execute('update profiles set preferred_language=?,updated_at=? where id=?',(lang,now(),u))
 c.commit(); c.close(); return profile(authorization)
@app.post('/api/v1/analyze/text')
async def analyze(v:Analyze,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); lang=normalize_language(v.language); result=await analyze_safely(v.text,lang); rid=str(uuid.uuid4()); c=db(); c.execute('insert into analysis_reports values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(rid,u,'text',v.text,'','',result['risk_score'],result['risk_level'],result['summary'],json.dumps(result['detected_red_flags']),json.dumps(result['verification_steps']),json.dumps(result['recommended_actions']),result['analysis_mode'],now())); c.commit(); c.close(); activity(u,'scan',f'{result["risk_level"]} risk content scan',str(result['risk_score'])+' / 100'); return {'id':rid,**result,'language':lang,'created_at':now()}
@app.post('/api/v1/analyze/file')
async def analyze_file(file:UploadFile=File(...),ocr_text:str=Form(''),language:str=Form('English'),authorization:Optional[str]=Header(None)):
 u=current_user(authorization); lang=normalize_language(language); data=await file.read(10*1024*1024+1)
 if len(data)>10*1024*1024: raise HTTPException(413,'Maximum file size is 10 MB.')
 ext=Path(file.filename or '').suffix.lower()
 if not ext and file.content_type:
  ext={'image/png':'.png','image/jpeg':'.jpg','image/webp':'.webp','application/pdf':'.pdf','text/plain':'.txt'}.get(file.content_type.lower(),'')
 if ext not in {'.txt','.pdf','.png','.jpg','.jpeg','.webp'}: raise HTTPException(415,'Supported types: TXT, PDF, PNG, JPG, WEBP.')
 text=''; mode=''; ocr_attempted=False
 if ext=='.txt': text=data.decode('utf-8','replace'); mode='Plain text extraction'
 elif ext=='.pdf':
  if not data.startswith(b'%PDF-'): raise HTTPException(415,'File content does not match PDF type.')
  try:
   from pypdf import PdfReader
   text='\n'.join(p.extract_text() or '' for p in PdfReader(io.BytesIO(data)).pages); mode='PDF text extraction'
  except Exception: text=''; mode='PDF extraction unavailable'
 else:
  valid_magic=(ext=='.png' and data.startswith(b'\x89PNG\r\n\x1a\n')) or (ext in {'.jpg','.jpeg'} and data.startswith(b'\xff\xd8\xff')) or (ext=='.webp' and data.startswith(b'RIFF') and data[8:12]==b'WEBP')
  if not valid_magic: raise HTTPException(415,'File signature does not match the selected image type.')
  try:
   from PIL import Image
   img=Image.open(io.BytesIO(data))
   img.verify()
  except Exception:
   raise HTTPException(422,'The uploaded image appears corrupted or unreadable.')
  tess_lang=TESSERACT_LANGS.get(lang,'eng')
  try:
   from PIL import Image
   import pytesseract
   try:
    text=pytesseract.image_to_string(Image.open(io.BytesIO(data)),lang=tess_lang)
   except Exception:
    text=pytesseract.image_to_string(Image.open(io.BytesIO(data)),lang='eng')
   mode='Local OCR'; ocr_attempted=True
  except Exception: mode='OCR unavailable'
  if not text.strip() and ocr_text.strip():
   text=ocr_text.strip()[:20000]; mode=f'Browser OCR (Tesseract.js, {lang})'; ocr_attempted=True
 if not text.strip():
  detail='No readable text was found in the image. Upload a clearer screenshot or paste the text directly.' if ocr_attempted else 'No readable text was extracted. Enable browser OCR or upload a text file.'
  raise HTTPException(422,detail)
 result=await analyze_safely(text,lang); result['analysis_mode']=result['analysis_mode']+'; '+mode
 fname=file.filename or ('screenshot'+ext)
 rid=str(uuid.uuid4()); c=db(); c.execute('insert into analysis_reports values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(rid,u,ext[1:],text,text,fname,result['risk_score'],result['risk_level'],result['summary'],json.dumps(result['detected_red_flags']),json.dumps(result['verification_steps']),json.dumps(result['recommended_actions']),result['analysis_mode'],now())); c.commit(); c.close(); activity(u,'scan',f'Analyzed {fname}',result['risk_level']); return {'id':rid,**result,'language':lang,'extracted_text':text}
@app.get('/api/v1/analyses')
def analyses(search:str='',risk_level:str='',page:int=1,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); rows=c.execute('select id,input_type,original_text,risk_score,risk_level,summary,created_at from analysis_reports where user_id=? and (?="" or risk_level=?) and (?="" or original_text like ?) order by created_at desc limit 30 offset ?',(u,risk_level,risk_level,search,'%'+search+'%',(max(1,page)-1)*30)).fetchall(); c.close(); return [dict(r) for r in rows]
@app.get('/api/v1/analyses/{rid}')
def analysis_detail(rid:str,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); r=c.execute('select * from analysis_reports where id=? and user_id=?',(rid,u)).fetchone(); c.close()
 if not r: raise HTTPException(404,'Report not found.')
 x=dict(r)
 for k in ['detected_red_flags','verification_steps','recommended_actions']: x[k]=json.loads(x[k])
 return x
@app.delete('/api/v1/analyses/{rid}')
def delete_analysis(rid:str,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); n=c.execute('delete from analysis_reports where id=? and user_id=?',(rid,u)).rowcount; c.commit(); c.close();
 if not n: raise HTTPException(404,'Report not found.')
 return {'ok':True}
_HIGH_RISK_TLDS={'xyz','top','click','work','zip','mov','tk','ml','ga','cf','gq','vip','icu','buzz','live','online','site','shop','club','fun','win','bid','loan','trade','finance','cfd','forex','cc','ws','cam','rest','sbs','info','biz'}
_SHORTENER_HOSTS={'bit.ly','tinyurl.com','t.co','rb.gy','cutt.ly','is.gd','shorturl.at','ow.ly','t.me','wa.me','chat.whatsapp.com','telegram.me','goo.gl'}
_FREE_HOSTING_SUFFIXES=('ngrok.io','ngrok-free.app','trycloudflare.com','herokuapp.com','onrender.com','github.io','blogspot.com','wordpress.com','wixsite.com','weebly.com','duckdns.org','firebaseapp.com','web.app','000webhostapp.com','netlify.app','vercel.app','pages.dev')
_OFFICIAL_BRAND_DOMAINS={
 'sebi':('sebi.gov.in',),
 'rbi':('rbi.org.in',),
 'nse':('nseindia.com',),
 'bse':('bseindia.com',),
 'zerodha':('zerodha.com',),
 'kite':('zerodha.com',),
 'groww':('groww.in',),
 'upstox':('upstox.com',),
 'angelone':('angelone.in',),
 'angelbroking':('angelone.in','angelbroking.com'),
 'icicidirect':('icicidirect.com',),
 'hdfcsec':('hdfcsec.com',),
 'sharekhan':('sharekhan.com',),
 'motilal':('motilaloswal.com',),
 '5paisa':('5paisa.com',),
 'paytm':('paytm.com','paytmmoney.com'),
 'phonepe':('phonepe.com',),
 'sbi':('sbi.co.in','onlinesbi.sbi'),
 'hdfc':('hdfcbank.com',),
 'icici':('icicibank.com',),
 'axis':('axisbank.com',),
 'kotak':('kotak.com','kotaksecurities.com'),
 'wazirx':('wazirx.com',),
 'coindcx':('coindcx.com',),
 'binance':('binance.com',),
 'coinbase':('coinbase.com',),
}
_SCAM_LINK_KEYWORDS=('guaranteed','double-money','vip-signal','profit-club','forex-vip','crypto-bonus','wealth-club','quick-return','daily-profit','passive-income','kyc-update','claim-bonus','recovery-fund','trading-vip','earn-daily','instant-profit')

def _host_matches_domain(host:str,domain:str)->bool:
 return host==domain or host.endswith('.'+domain)

def _analyze_platform_url(raw_url:str,registration_id:str=''):
 raw=raw_url.strip()
 url=raw if '://' in raw else 'https://'+raw
 try:
  parsed=urllib.parse.urlparse(url)
  host=(parsed.hostname or '').encode('idna').decode('ascii').lower()
  if not host or '.' not in host: raise ValueError()
 except Exception:
  raise HTTPException(422,'Enter a valid website domain.')
 https=parsed.scheme=='https'; tls={}; indicators=[]; severe=0
 if not https: indicators.append('Website URL does not use HTTPS.'); severe+=1
 if '@' in (parsed.netloc or ''): indicators.append('URL contains "@" userinfo, a common phishing trick to disguise the real destination.'); severe+=2
 if parsed.port not in (None,80,443): indicators.append(f'URL uses a non-standard port ({parsed.port}).'); severe+=1
 try:
  import ipaddress
  ipaddress.ip_address(host)
  indicators.append('URL points directly to a raw IP address instead of a registered company domain.'); severe+=2
 except ValueError:
  pass
 tld=host.split('.')[-1]
 if tld in _HIGH_RISK_TLDS: indicators.append(f'Domain uses a higher-risk or frequently abused top-level domain (.{tld}).'); severe+=1
 if host.startswith('xn--') or '.xn--' in host: indicators.append('Internationalized domain (punycode): check carefully for lookalike characters.'); severe+=2
 if any(_host_matches_domain(host,s) for s in _SHORTENER_HOSTS): indicators.append('Link uses a URL shortener or messaging invite that hides the final destination.'); severe+=2
 if any(_host_matches_domain(host,s) for s in _FREE_HOSTING_SUFFIXES): indicators.append('Platform is hosted on a free/temporary or tunnel domain rather than an established corporate domain.'); severe+=2
 if host.count('-')>=3 or host.count('.')>=3: indicators.append('Domain has excessive hyphens or nested subdomains, a common pattern in cloned sites.'); severe+=1
 compact_host=re.sub(r'[^a-z0-9]','',host)
 for brand,officials in _OFFICIAL_BRAND_DOMAINS.items():
  if any(_host_matches_domain(host,d) for d in officials): continue
  if brand in compact_host:
   indicators.append(f'Domain contains "{brand}" but is not an official {brand.upper()} domain ({", ".join(officials)}). Possible brand impersonation.'); severe+=2
   break
 full_lower=(host+(parsed.path or '')+(parsed.query or '')).lower()
 if parsed.path.lower().endswith('.apk'): indicators.append('Link points directly to an Android APK download; unregulated trading APKs are a major fraud vector.'); severe+=2
 hit_kw=next((k for k in _SCAM_LINK_KEYWORDS if k in full_lower),None)
 if hit_kw: indicators.append(f'URL contains deceptive investment/urgency phrasing ("{hit_kw}").'); severe+=1
 reg=(registration_id or '').strip().upper()
 if reg and not re.match(r'^IN[A-Z]\d{6,12}$',reg): indicators.append('Provided registration ID does not match standard SEBI intermediary format (e.g., INZ000xxxxxx); verify directly on SEBI.'); severe+=1
 try:
  ctx=ssl.create_default_context(); sock=socket.create_connection((host,443),timeout=3); ss=ctx.wrap_socket(sock,server_hostname=host); cert=ss.getpeercert(); tls={'issuer':dict(x[0] for x in cert.get('issuer',[])).get('organizationName','Unknown issuer'),'expires':cert.get('notAfter'),'valid':True}; ss.close()
 except Exception as e:
  tls={'check':'Unavailable','detail':type(e).__name__}; indicators.append('Live TLS certificate check could not be completed.')
 risk_level='CRITICAL' if severe>=4 else 'HIGH' if severe>=2 else 'MEDIUM' if indicators else 'LOW'
 status='High risk — likely fake or suspicious platform link' if severe>=2 else ('Potential warning signs' if indicators else 'Unable to establish legitimacy')
 return url,host,https,tls,indicators,status,risk_level

@app.post('/api/v1/verify/platform')
def verify(v:Verify,authorization:Optional[str]=Header(None)):
 u=current_user(authorization)
 url,host,https,tls,indicators,status,risk_level=_analyze_platform_url(v.url,v.registration_id)
 rid=str(uuid.uuid4()); steps=['Verify the legal entity and registration directly using SEBI or RBI official directories.','HTTPS only encrypts traffic; it does not establish regulatory registration.','Never install sideloaded APK files or log into trading portals sent via Telegram/WhatsApp.']
 c=db(); c.execute('insert into platform_verifications values(?,?,?,?,?,?,?,?,?,?,?,?,?)',(rid,u,v.name,url,host,v.registration_id,int(https),json.dumps(tls),status,json.dumps(indicators),json.dumps(['SEBI official directory','RBI official directory']),json.dumps(steps),now())); c.commit(); c.close(); activity(u,'verify','Platform domain checked',host)
 return {'id':rid,'platform_name':v.name,'domain':host,'https_valid':https,'tls_details':tls,'status':status,'risk_level':risk_level,'risk_indicators':indicators,'registry_connected':False,'verification_sources':['https://www.sebi.gov.in/','https://www.rbi.org.in/'],'recommended_steps':steps}
@app.get('/api/v1/verify/history')
def verify_history(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); x=c.execute('select * from platform_verifications where user_id=? order by created_at desc limit 20',(u,)).fetchall(); c.close(); return [dict(i) for i in x]
@app.get('/api/v1/dashboard/summary')
def dashboard(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); total=c.execute('select count(*) from analysis_reports where user_id=?',(u,)).fetchone()[0]; high=c.execute("select count(*) from analysis_reports where user_id=? and risk_level in ('HIGH','CRITICAL')",(u,)).fetchone()[0]; low=c.execute("select count(*) from analysis_reports where user_id=? and risk_level='LOW'",(u,)).fetchone()[0]; platforms=c.execute('select count(*) from platform_verifications where user_id=?',(u,)).fetchone()[0]; completed=c.execute("select count(*) from user_learning_progress where user_id=? and status='completed'",(u,)).fetchone()[0]; dist={r['risk_level']:r['n'] for r in c.execute('select risk_level,count(*) n from analysis_reports where user_id=? group by risk_level',(u,))}; p=c.execute('select full_name,preferred_language from profiles where id=?',(u,)).fetchone(); rec=c.execute('select kind,title,detail,created_at from activity where user_id=? order by created_at desc limit 6',(u,)).fetchall();
 from datetime import date,timedelta
 series=[]
 for n in range(6,-1,-1):
  day=date.today()-timedelta(days=n); count=c.execute('select count(*) from analysis_reports where user_id=? and date(created_at)=?',(u,day.isoformat())).fetchone()[0]; vcount=c.execute('select count(*) from platform_verifications where user_id=? and date(created_at)=?',(u,day.isoformat())).fetchone()[0]; series.append({'day':day.strftime('%a'),'count':count,'verify_count':vcount})
 c.close(); return {'name':p['full_name'],'preferred_language':normalize_language(p['preferred_language']),'metrics':{'analyzed':total,'high_risk':high,'low_risk':low,'platforms_checked':platforms,'lessons_completed':completed,'lessons_total':10},'risk_distribution':dist,'weekly_scans':series,'recent_activity':[dict(i) for i in rec],'service_status':{'analysis':'Groq AI active (with rule-based fallback)' if ai.is_configured() else 'Rule-based fallback active','groq':ai.status(),'registry':'Not connected'}}
LESSONS=[('investing-basics','Investing basics & risk vs return','Understand the relationship between possible returns and risk.'),('regulated-markets','How regulated stock markets work','Learn the role of exchanges, brokers, and regulators.'),('scam-overview','Common investment scams','Recognize common fraud patterns before sending money.'),('ponzi-pyramid','Ponzi, pyramid & MLM schemes','Spot unsustainable recruitment and payout models.'),('fake-trading-apps','Fake trading apps & cloned portals','Check apps and broker portals using trusted sources.'),('phishing-vishing','Phishing, vishing & impersonation','Identify messages that misuse authority or steal credentials.'),('social-pump-dump','Social media pump-and-dump fraud','Understand coordinated hype and private group pressure.'),('upi-safety','UPI, QR codes & payment safety','Use payment tools safely and protect authentication secrets.'),('online-hygiene','Safe online investment hygiene','Build habits for safer online financial decisions.'),('cybersecurity','Personal financial cybersecurity','Protect accounts, devices, and recovery channels.')]
@app.get('/api/v1/education/lessons')
def lessons(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); out=[]
 for i,(slug,title,summary) in enumerate(LESSONS):
  row=c.execute('select * from educational_lessons where slug=?',(slug,)).fetchone()
  if not row:
   lid=str(uuid.uuid5(uuid.NAMESPACE_URL,slug)); content=f"# {title}\n\n{summary}\n\n## Pause and verify\n\nUse contact details from official websites. Never let urgency substitute for independent checks. Real investing involves risk, and past returns do not guarantee future results.\n\n## Practical checklist\n\n- Verify the intermediary through official regulator resources.\n- Read fees, withdrawal terms, and risk disclosures.\n- Do not share OTPs, PINs, or passwords."
   c.execute('insert into educational_lessons values(?,?,?,?,?,?,?,?,?,?,?,?)',(lid,slug,'Investor safety',i+1,title,summary,content,json.dumps(['A message promises unusually high fixed returns.']),json.dumps(['Guaranteed return','Request for OTP','Pressure to act immediately']),json.dumps(['Verify through official portals','Pause before transferring funds','Keep evidence']),6,now())); c.commit()
   row=c.execute('select * from educational_lessons where slug=?',(slug,)).fetchone()
  prog=c.execute('select status from user_learning_progress where user_id=? and lesson_id=?',(u,row['id'])).fetchone(); out.append({'id':row['id'],'slug':slug,'title':title,'summary':summary,'minutes':6,'status':prog['status'] if prog else 'not_started'})
 c.close(); return out
@app.get('/api/v1/education/lessons/{slug}')
def lesson(slug:str,authorization:Optional[str]=Header(None)):
 lessons(authorization); c=db(); r=c.execute('select * from educational_lessons where slug=?',(slug,)).fetchone(); c.close()
 if not r: raise HTTPException(404,'Lesson not found')
 return {**dict(r),'examples':json.loads(r['examples']),'warning_signs':json.loads(r['warning_signs']),'prevention_tips':json.loads(r['prevention_tips']),'questions':[{'id':f'q{i}','question':q,'options':['Pause and verify independently','Send money quickly','Share an OTP','Trust the message'] ,'answer':0,'explanation':'Independent verification and protecting credentials reduce fraud risk.'} for i,q in enumerate([f'What should you do when you see a promise of guaranteed returns in {r["title"]}?','How can you verify an investment offer?','Which information should never be shared?'],1)]}
@app.post('/api/v1/education/lessons/{slug}/quiz/submit')
def submit_quiz(slug:str,answers:list[int],authorization:Optional[str]=Header(None)):
 u=current_user(authorization); lesson( slug,authorization); lid=str(uuid.uuid5(uuid.NAMESPACE_URL,slug)); score=sum(1 for x in answers[:3] if x==0); total=3; pct=round(score/total*100); c=db(); c.execute('insert into user_learning_progress values(?,?,?,?,?,?) on conflict(user_id,lesson_id) do update set status="completed",best_quiz_score=max(best_quiz_score,excluded.best_quiz_score),completed_at=excluded.completed_at',(str(uuid.uuid4()),u,lid,'completed',pct,now())); c.execute('insert into quiz_attempts values(?,?,?,?,?,?,?,?)',(str(uuid.uuid4()),u,lid,score,total,pct,json.dumps(answers[:3]),now())); c.commit(); c.close(); activity(u,'lesson','Lesson completed',slug); return {'score':score,'total':total,'percentage':pct,'passed':pct>=67}
@app.get('/api/v1/education/progress')
def progress(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); n=c.execute("select count(*) from user_learning_progress where user_id=? and status='completed'",(u,)).fetchone()[0]; c.close(); return {'completed':n,'total':10,'percentage':round(n*10)}
NON_RELATED_REPLY='It is a non related topic sorry'
SAFETY_TOPIC_PATTERN=re.compile(r'\b(scam|fraud|safe|safety|invest|investment|investor|stock|stocks|share|shares|crypto|bitcoin|trading|broker|advisor|adviser|platform|app|apk|link|url|domain|website|phishing|vishing|impersonat|ponzi|pyramid|mlm|pump|dump|sebi|rbi|sachet|scores|cyber|cybercrime|1930|police|bank|upi|qr|payment|transfer|deposit|withdraw|withdrawal|refund|otp|pin|cvv|password|credential|anydesk|screen.?share|remote|telegram|whatsapp|guaranteed|returns|profit|bonus|verify|verification|report|evidence|scamshield)\b',re.I)
_INDIC_SAFETY_KEYWORDS=(
 # Hindi & Hinglish
 'धोखा','धोखाधड़ी','स्कैम','निवेश','सुरक्षित','सुरक्षा','शेयर','क्रिप्टो','ब्रोकर','सलाहकार','ओटीपी','पिन','पासवर्ड','यूपीआई','भुगतान','बैंक','सेबी','आरबीआई','साइबर','पैसे','पैसा','खाता','लिंक','ऐप','गारंटी','रिटर्न','लाभ','जांच','शिकायत','ट्रेडिंग','फर्जी','नकली','रकम','बोनस','रिफंड','निकासी','पुलिस','हेल्पलाइन','मदद','सहायता','वापस','संदेश','मैसेज','व्हाट्सएप','नमस्ते','सावधान','बचें','dhokha','nivesh','farzi','nakli','surakshit','paise','khata','madad','namaste',
 # Kannada & Kanglish
 'ವಂಚನೆ','ಸ್ಕ್ಯಾಮ್','ಹೂಡಿಕೆ','ಸುರಕ್ಷಿತ','ಸುರಕ್ಷತೆ','ಶೇರು','ಕ್ರಿಪ್ಟೋ','ಬ್ರೋಕರ್','ಸಲಹೆಗಾರ','ಒಟಿಪಿ','ಪಿನ್','ಪಾಸ್‌ವರ್ಡ್','ಯುಪಿಐ','ಪಾವತಿ','ಬ್ಯಾಂಕ್','ಸೆಬಿ','ಆರ್‌ಬಿಐ','ಸೈಬರ್','ಹಣ','ಖಾತೆ','ಲಿಂಕ್','ಆ್ಯಪ್','ಖಚಿತ','ಲಾಭ','ಪರಿಶೀಲನೆ','ದೂರು','ಟ್ರೇಡಿಂಗ್','ನಕಲಿ','ಪೊಲೀಸ್','ಮರುಪಾವತಿ','ಸಹಾಯ','ಸಂದೇಶ','ವಾಪಸ್','ನಮಸ್ಕಾರ','vanchane','hudike','hana','sahaya','namaskara',
 # Telugu & Tenglish
 'మోసం','స్కామ్','పెట్టుబడి','సురక్షిత','భద్రత','షేర్','క్రిప్టో','బ్రోకర్','సలహాదారు','ఓటీపీ','పిన్','పాస్‌వర్డ్','యూపీఐ','చెల్లింపు','బ్యాంక్','సెబీ','ఆర్బీఐ','సైబర్','డబ్బు','ఖాతా','లింక్','యాప్','హామీ','లాభం','ధృవీకరణ','ఫిర్యాదు','ట్రేడింగ్','నకిలీ','పోలీసు','సహాయం','సందేశం','వాపస్','నమస్కారం','mosam','pettubadi','dabbu','sahayam','namaskaram',
 # Tamil & Tanglish
 'மோசடி','ஸ்கேம்','முதலீடு','பாதுகாப்பு','பாதுகாப்பான','பங்கு','கிரிப்டோ','தரகர்','ஆலோசகர்','ஓடிபி','பின்','கடவுச்சொல்','யூபிஐ','பணம்','வங்கி','செபி','ஆர்பிஐ','சைபர்','கணக்கு','இணைப்பு','செயலி','உறுதி','லாபம்','சரிபார்ப்பு','புகார்','வர்த்தகம்','போலி','காவல்துறை','உதவி','செய்தி','வணக்கம்','mosadi','panam','muthaleedu','uthavi','vanakkam',
 # Malayalam & Manglish
 'തട്ടിപ്പ്','സ്കാം','നിക്ഷേപം','സുരക്ഷിത','സുരക്ഷ','ഓഹരി','ക്രിപ്റ്റോ','ബ്രോക്കർ','ഉപദേഷ്ടാവ്','ഒടിപി','പിൻ','പാസ്‌വേഡ്','യുപിഐ','പണം','ബാങ്ക്','സെബി','ആർബിഐ','സൈബർ','അക്കൗണ്ട്','ലിങ്ക്','ആപ്പ്','ഉറപ്പായ','ലാഭം','പരിശോധന','പരാതി','ട്രേഡിംഗ്','വ്യാജ','പോലീസ്','സഹായം','സന്ദേശം','നമസ്കാരം','thattippu','nivesham','sahayam','namaskaram',
)
def is_related_safety_topic(message:str)->bool:
 text=message or ''
 lowered=text.lower()
 return bool(SAFETY_TOPIC_PATTERN.search(text)) or any(k in text or k in lowered for k in _INDIC_SAFETY_KEYWORDS)
@app.post('/api/v1/chat/message')
async def chat(v:Chat,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); sid=v.session_id or str(uuid.uuid4()); lang=normalize_language(v.language)
 if v.session_id:
  c=db(); found=c.execute('select 1 from chat_sessions where id=? and user_id=?',(sid,u)).fetchone(); c.close()
  if not found: raise HTTPException(404,'Chat session not found.')
 lower=v.message.lower(); related=is_related_safety_topic(v.message)
 answer={
  'Kannada':'ಹಣ ಕಳುಹಿಸುವ ಮೊದಲು ಅಧಿಕೃತ SEBI ಅಥವಾ RBI ಮೂಲಗಳಿಂದ ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ. OTP, PIN ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. ಈಗಾಗಲೇ ಹಣ ಕಳುಹಿಸಿದ್ದರೆ ಬ್ಯಾಂಕ್‌ಗೆ ತಕ್ಷಣ ತಿಳಿಸಿ ಮತ್ತು 1930 (cybercrime.gov.in) ಗೆ ದೂರು ನೀಡಿ.',
  'Hindi':'पैसे भेजने से पहले आधिकारिक SEBI या RBI स्रोतों से स्वतंत्र रूप से जाँचें। OTP, PIN या पासवर्ड साझा न करें। यदि पैसे भेज दिए हैं तो तुरंत अपने बैंक को सूचित करें और 1930 (cybercrime.gov.in) पर रिपोर्ट करें।',
  'Telugu':'డబ్బు పంపే ముందు అధికారిక SEBI లేదా RBI వనరుల ద్వారా స్వతంత్రంగా ధృవీకరించండి. OTP, PIN లేదా పాస్‌వర్డ్ పంచుకోవద్దు. ఇప్పటికే డబ్బు పంపితే వెంటనే మీ బ్యాంక్‌కు తెలియజేసి 1930 (cybercrime.gov.in) లో ఫిర్యాదు చేయండి.',
  'Tamil':'பணம் அனுப்பும் முன் அதிகாரப்பூர்வ SEBI அல்லது RBI ஆதாரங்களில் சுயாதீனமாகச் சரிபார்க்கவும். OTP, PIN அல்லது கடவுச்சொல்லைப் பகிர வேண்டாம். ஏற்கனவே பணம் அனுப்பியிருந்தால் உடனே வங்கிக்குத் தெரிவித்து 1930 (cybercrime.gov.in) இல் புகார் செய்யவும்.',
  'Malayalam':'പണം അയയ്ക്കുന്നതിന് മുമ്പ് ഔദ്യോഗിക SEBI അല്ലെങ്കിൽ RBI ഉറവിടങ്ങളിൽ സ്വതന്ത്രമായി പരിശോധിക്കുക. OTP, PIN, പാസ്‌വേഡ് എന്നിവ പങ്കിടരുത്. ഇതിനകം പണം അയച്ചിട്ടുണ്ടെങ്കിൽ ഉടൻ ബാങ്കിൽ അറിയിച്ച് 1930 (cybercrime.gov.in) ൽ പരാതി നൽകുക.',
 }.get(lang,'Pause before acting. Verify the entity independently through official SEBI or RBI resources. Never share an OTP, PIN, password, or remote access. If you have already transferred funds, contact your bank immediately and call India’s cyber fraud helpline at 1930. I can help explain general safety steps, but I cannot verify a specific person or provide investment advice.')
 if not related: answer=NON_RELATED_REPLY
 mode='Groq ('+ai.MODEL+')' if ai.is_configured() else 'Deterministic safety guidance fallback; Groq API key missing'
 if ai.is_configured():
  try: answer=await ai.chat_with_groq(v.message,lang)
  except Exception: answer=(NON_RELATED_REPLY if not related else answer); mode='Deterministic safety guidance fallback; Groq request failed'
 if answer.strip()!=NON_RELATED_REPLY and any(x in lower for x in ['stock','share','crypto','buy','invest','स्टॉक','शेयर','क्रिप्टो','निवेश','ಹೂಡಿಕೆ','ಶೇರು','ಕ್ರಿಪ್ಟೋ','షేర్','క్రిప్టో','పెట్టుబడి','பங்கு','கிரிப்டோ','முதலீடு','ഓഹരി','ക്രിപ്റ്റോ','നിക്ഷേപം']) and 'cannot recommend' not in answer.lower() and _LOCAL_INVEST_DISCLAIMER[lang].strip() not in answer: answer+=_LOCAL_INVEST_DISCLAIMER[lang]
 c=db()
 if not v.session_id: c.execute('insert into chat_sessions values(?,?,?,?,?,?)',(sid,u,v.message[:48],lang,now(),now()))
 else: c.execute('update chat_sessions set updated_at=? where id=?',(now(),sid))
 c.execute('insert into chat_messages values(?,?,?,?,?,?,?)',(str(uuid.uuid4()),sid,u,'user',v.message,lang,now())); c.execute('insert into chat_messages values(?,?,?,?,?,?,?)',(str(uuid.uuid4()),sid,u,'assistant',answer,lang,now())); c.commit(); c.close(); return {'session_id':sid,'reply':answer,'language':lang,'mode':mode}
@app.get('/api/v1/chat/sessions')
def chat_sessions(authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); rows=c.execute('select * from chat_sessions where user_id=? order by updated_at desc',(u,)).fetchall(); c.close(); return [dict(r) for r in rows]
@app.get('/api/v1/chat/sessions/{sid}/messages')
def chat_messages(sid:str,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); rows=c.execute('select role,content,language,created_at from chat_messages where session_id=? and user_id=? order by created_at',(sid,u)).fetchall(); c.close(); return [dict(r) for r in rows]
@app.delete('/api/v1/chat/sessions/{sid}')
def delete_chat(sid:str,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); c.execute('delete from chat_sessions where id=? and user_id=?',(sid,u)); c.execute('delete from chat_messages where session_id=? and user_id=?',(sid,u)); c.commit(); c.close(); return {'ok':True}
@app.get('/api/v1/emergency/scenarios')
def emergency(): return [{'title':t,'steps':s} for t,s in [('I transferred money to a suspected scammer',['Call your bank fraud desk now; ask them to flag or freeze the transaction.','Call 1930 promptly and report at cybercrime.gov.in.','Save UTR, account details, messages, and screenshots.']),('I shared an OTP, PIN, password, or banking credentials',['Call your bank and block affected access immediately.','Change passwords from a clean device; revoke active sessions.','Call 1930 and preserve evidence.']),('I installed a suspicious APK or screen-sharing app',['Disconnect the device from the network.','Call your bank from a separate trusted phone and freeze access.','Remove the app, revoke permissions, and seek trusted technical help.']),('I deposited funds into a fake platform',['Stop deposits; do not pay release or tax fees.','Contact your bank and report at 1930 and cybercrime.gov.in.','Preserve app details, receipts, chats, and wallet addresses.']),('Someone impersonates an advisor or bank official',['End the call and do not share credentials.','Contact the institution through its official website or card number.','Report impersonation and retain messages or call records.'])]]
@app.get('/api/v1/analyses/{rid}/pdf')
def pdf(rid:str,authorization:Optional[str]=Header(None)):
 u=current_user(authorization); c=db(); r=c.execute('select * from analysis_reports where id=? and user_id=?',(rid,u)).fetchone(); c.close()
 if not r: raise HTTPException(404,'Report not found')
 # Small dependency-free PDF generator.
 def pdf_line(s):
  clean=s.encode('ascii','replace').decode('ascii')[:85]
  return clean.replace('\\','\\\\').replace('(','\\(').replace(')','\\)')
 summary_text=r['summary'] or ''
 summary_chunks=[summary_text[i:i+85] for i in range(0,min(len(summary_text),255),85)] or ['']
 lines=['ScamShield_AI Risk Assessment',f'Risk: {r["risk_level"]} ({r["risk_score"]}/100)',*summary_chunks,'','Initial risk assessment only. Independently verify before transferring money.']
 stream='BT /F1 12 Tf 50 790 Td '+''.join(f'({pdf_line(x)}) Tj 0 -22 Td ' for x in lines)+'ET'
 stream_bytes=stream.encode('ascii')
 objs=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>','<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',f'<< /Length {len(stream_bytes)} >>\nstream\n{stream}\nendstream']; out='%PDF-1.4\n'; ofs=[0]
 for i,o in enumerate(objs,1): ofs.append(len(out.encode('ascii'))); out+=f'{i} 0 obj\n{o}\nendobj\n'
 xref=len(out.encode('ascii')); out+='xref\n0 6\n0000000000 65535 f \n'+''.join(f'{a:010d} 00000 n \n' for a in ofs[1:])+f'trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF'; return Response(out.encode('ascii'),media_type='application/pdf',headers={'Content-Disposition':'attachment; filename="scamshield-report.pdf"'})
def _frontend_dir()->Path:
 p=ROOT/'frontend'
 if p.is_dir(): return p
 cwd_p=Path.cwd()/'frontend'
 return cwd_p if cwd_p.is_dir() else p
@app.get('/',response_class=HTMLResponse)
def index(): return (_frontend_dir()/'index.html').read_text(encoding='utf-8')
@app.get('/app.css')
def css(): return Response((_frontend_dir()/'app.css').read_text(encoding='utf-8'),media_type='text/css')
@app.get('/app.js')
def js(): return Response((_frontend_dir()/'app.js').read_text(encoding='utf-8'),media_type='text/javascript')
@app.get('/favicon.ico')
def favicon(): return Response(status_code=204)
