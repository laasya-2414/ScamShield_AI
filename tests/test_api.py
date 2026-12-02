from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

def register():
    r=client.post('/api/v1/auth/register',json={'name':'Test User','email':'test-'+__import__('uuid').uuid4().hex+'@example.com','password':'a-long-test-password'})
    assert r.status_code==200
    return {'Authorization':'Bearer '+r.json()['token']}

def test_fallback_detects_scam_and_saves_report():
    h=register()
    r=client.post('/api/v1/analyze/text',headers=h,json={'text':'Guaranteed 35% returns in 15 days. Send OTP and pay today to join our VIP Telegram.'})
    assert r.status_code==200
    data=r.json()
    assert data['risk_level'] in ('HIGH','CRITICAL')
    assert data['analysis_mode'].startswith('Deterministic')
    assert data['detected_red_flags']
    assert client.get('/api/v1/analyses/'+data['id'],headers=h).status_code==200

def test_dashboard_uses_user_owned_data():
    a=register(); b=register()
    client.post('/api/v1/analyze/text',headers=a,json={'text':'Guaranteed returns, act now and send OTP'})
    assert client.get('/api/v1/analyses',headers=b).json()==[]
    assert client.get('/api/v1/dashboard/summary',headers=b).json()['metrics']['analyzed']==0

def test_platform_never_claims_registry_verification():
    h=register()
    r=client.post('/api/v1/verify/platform',headers=h,json={'name':'Demo','url':'example.com'})
    assert r.status_code==200
    assert r.json()['registry_connected'] is False
    assert r.json()['status']!='Verified through official records'

def test_lesson_progress_and_chat_fallback():
    h=register()
    lessons=client.get('/api/v1/education/lessons',headers=h).json()
    assert len(lessons)==10
    q=client.get('/api/v1/education/lessons/investing-basics',headers=h)
    assert len(q.json()['questions'])==3
    result=client.post('/api/v1/education/lessons/investing-basics/quiz/submit',headers=h,json=[0,0,0])
    assert result.status_code==200 and result.json()['passed']
    assert client.get('/api/v1/education/progress',headers=h).json()['completed']==1
    c=client.post('/api/v1/chat/message',headers=h,json={'message':'I shared my OTP','language':'Hindi'})
    assert 'OTP' in c.json()['reply']

def test_pdf_download_is_pdf():
    h=register(); r=client.post('/api/v1/analyze/text',headers=h,json={'text':'urgent offer'})
    pdf=client.get('/api/v1/analyses/'+r.json()['id']+'/pdf',headers=h)
    assert pdf.status_code==200 and pdf.content.startswith(b'%PDF-1.4')

def test_benign_newsletter_stays_low_risk():
    h=register()
    r=client.post('/api/v1/analyze/text',headers=h,json={'text':'Monthly investor newsletter: the index closed 0.4% higher. Read the published risk disclosure and consult your registered advisor.'})
    assert r.status_code==200
    assert r.json()['risk_level']=='LOW'

def test_text_upload_extracts_and_saves_evidence():
    h=register()
    r=client.post('/api/v1/analyze/file',headers=h,files={'file':('offer.txt',b'Guaranteed 30% returns today. Send OTP now.','text/plain')})
    assert r.status_code==200
    assert 'Guaranteed 30%' in r.json()['extracted_text']
    assert r.json()['risk_level'] in ('HIGH','CRITICAL')

def test_upload_rejects_extension_and_magic_mismatch():
    h=register()
    bad_ext=client.post('/api/v1/analyze/file',headers=h,files={'file':('run.exe',b'hello','application/octet-stream')})
    assert bad_ext.status_code==415
    bad_magic=client.post('/api/v1/analyze/file',headers=h,files={'file':('fake.pdf',b'not a pdf','application/pdf')})
    assert bad_magic.status_code==415

def test_unreadable_pdf_and_image_fail_honestly():
    h=register()
    pdf=client.post('/api/v1/analyze/file',headers=h,files={'file':('empty.pdf',b'%PDF-1.4\nnot a readable document','application/pdf')})
    assert pdf.status_code==422
    image=client.post('/api/v1/analyze/file',headers=h,files={'file':('empty.png',b'\x89PNG\r\n\x1a\ninvalid image bytes','image/png')})
    assert image.status_code==422

def test_report_deletion_is_owner_scoped():
    owner=register(); stranger=register()
    report=client.post('/api/v1/analyze/text',headers=owner,json={'text':'urgent offer'}).json()
    assert client.delete('/api/v1/analyses/'+report['id'],headers=stranger).status_code==404
    assert client.get('/api/v1/analyses/'+report['id'],headers=owner).status_code==200
    assert client.delete('/api/v1/analyses/'+report['id'],headers=owner).json()=={'ok':True}
    assert client.get('/api/v1/analyses/'+report['id'],headers=owner).status_code==404

def test_profile_update_and_chat_session_isolation():
    owner=register(); other=register()
    changed=client.patch('/api/v1/profile',headers=owner,json={'full_name':'Updated Name','preferred_language':'Tamil'})
    assert changed.status_code==200
    assert changed.json()['full_name']=='Updated Name'
    chat=client.post('/api/v1/chat/message',headers=owner,json={'message':'How do I stay safe?','language':'English'}).json()
    assert client.get('/api/v1/chat/sessions/'+chat['session_id']+'/messages',headers=owner).status_code==200
    assert client.get('/api/v1/chat/sessions/'+chat['session_id']+'/messages',headers=other).json()==[]
    assert client.delete('/api/v1/chat/sessions/'+chat['session_id'],headers=owner).json()=={'ok':True}

def test_missing_auth_is_rejected_for_private_data():
    assert client.get('/api/v1/analyses').status_code==401
    assert client.get('/api/v1/dashboard/summary').status_code==401
