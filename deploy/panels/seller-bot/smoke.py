from pathlib import Path
from playwright.sync_api import sync_playwright
import json
from bot import screen, ui
from tempfile import TemporaryDirectory
state = TemporaryDirectory()
ui.state_root = Path(state.name)
plan=dict(id=42,price_toman=30000,user_count=2,volume_h="20 GB",days=30,users_h="2",title="Test")
cat=dict(admin_id=12,has_card=True,card_name="TEST",plans=[plan],business_name="Demo")
for k in ['home','list:0','p:42','n:2','guide','setup','android','help']:
 assert screen(cat,k,'seller')['reply_markup']['inline_keyboard']
try:screen(dict(cat,admin_id=13),'home','')
except ValueError:pass
else:raise AssertionError()
with sync_playwright() as pw:
 b=pw.chromium.launch(channel='chrome')
 page=b.new_page(viewport=dict(width=320,height=700))
 errors=[]
 page.on('pageerror',lambda e: errors.append(str(e)))
 calls=[]
 def route(r):
  url=r.request.url
  if r.request.resource_type=='script':return r.fulfill(body='',content_type='application/javascript')
  if '/pay/r/' in url:return r.fulfill(content_type="text/html; charset=utf-8",body=(Path(__file__).resolve().parents[1]/'settle-web/pay_portal.html').read_text('utf8'))
  if 'api/catalog' in url:return r.fulfill(json=cat)
  if 'api/signup' in url:
   calls.append(r.request.post_data_json)
   return r.fulfill(json=dict(order=dict(id=10,days=30,gib=20,expires_ts=2000000000,card_name='TEST',card_number='1111222233334444',pay_amount=30000),username='demo'))
  return r.fulfill(json={})
 page.route('**/*',route)
 for id in (13,12):
  key=str(id)+'-'+'a'*32
  page.goto('https://test.invalid/pay/r/'+key+'#radin')
  page.wait_for_timeout(200)
  print(errors)
  if id==13:
   assert not page.locator('#options12').count()
   continue
  assert page.evaluate('document.documentElement.scrollWidth')<=320
  page.fill('#su-mobile','09123456789',timeout=2000)
  page.fill('#su-name','demo')
  page.click('#next12', timeout=2000)
  page.wait_for_timeout(200)
  print(errors)
  assert len(calls)==1 and calls[0]['shop']==key and calls[0]['plan_id']==42
  assert page.locator('#step-pay').is_visible()
  assert page.inner_text('#pay-card-name')=='TEST'
  cat['has_card']=False
  page.reload()
  page.wait_for_timeout(300)
  assert not page.locator('#details12').is_visible()
 assert not errors,errors
 b.close()
state.cleanup()
print('passed')
