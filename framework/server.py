"""Local review API and Vietnamese evidence dashboard; no external notifications."""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs
from pathlib import Path
from threading import Event, Thread
import json,argparse,sqlite3,os
from . import guidance
from .store import ACTIVITY_PAGE_SIZE,Store

DASHBOARD_ASSETS = {
 '/': ('dashboard.html', 'text/html'),
 '/dashboard.css': ('dashboard.css', 'text/css'),
 '/dashboard.js': ('dashboard.js', 'text/javascript'),
}
def serve(root,project,port=8767,key=None):
 store=Store(root,project)
 class Handler(BaseHTTPRequestHandler):
  def send(self,value,status=200):
   data=json.dumps(value,ensure_ascii=False,allow_nan=False).encode();self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data)
  def do_GET(self):
   q=parse_qs(urlparse(self.path).query);path=urlparse(self.path).path
   try:
    if path in DASHBOARD_ASSETS:
     filename,content_type=DASHBOARD_ASSETS[path]
     data=Path(__file__).with_name(filename).read_bytes();self.send_response(200);self.send_header('Content-Type',content_type+'; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data);return
    if path=='/api/health':return self.send({'status':'ok','algorithm':'XGBoost','root':str(store.root.resolve()),**store.metadata()})
    if path=='/api/training':
     p=Path(project);return self.send({'dataset':json.loads((p/'reports/dataset.json').read_text()),'frozen':json.loads((p/'reports/sampled_stratified/metrics.json').read_text()),'retraining_proof':json.loads((Path(root)/'training-proof.json').read_text()) if (Path(root)/'training-proof.json').exists() else None})
    if path=='/api/summary':
     if q.get('view')==['overview']:return self.send(store.overview_summary())
     metadata=store.metadata()
     sources=store.source_summary()
     counts={t:store.query('SELECT COUNT(*) n FROM '+t)[0]['n'] for t in ['flows','units','hunts','feedback']}
     counts['events']=sum(row['n'] for row in sources)
     return self.send({'metadata':metadata,'counts':counts,'sources':sources,'active_run':metadata.get('active_run')})
    if path=='/api/activity':
     before=None
     if 'before_time' in q or 'before_id' in q:
      before=(float(q['before_time'][0]),q['before_id'][0])
     rows=store.recent_activity(q.get('source',[''])[0],q.get('period',['all'])[0],
                                q.get('search',[''])[0],q.get('scope',['all'])[0],
                                before=before,lookahead=True)
     next_cursor=None
     if len(rows)>ACTIVITY_PAGE_SIZE:
      last=rows[ACTIVITY_PAGE_SIZE-1]
      next_cursor={'event_time':last['event_time'],'event_id':last['event_id']}
     return self.send({'rows':rows[:ACTIVITY_PAGE_SIZE],'next_cursor':next_cursor})
    if path=='/api/units':return self.send(store.query("SELECT unit_id,run_id,start,end,actor_ip,target_ip,score,flow_count,scenario FROM units ORDER BY score DESC LIMIT 120"))
    if path=='/api/investigations':
     return self.send(store.investigation_list(q.get('search',[''])[0],q.get('status',['all'])[0],
                                               int(q.get('offset',['0'])[0]),int(q.get('limit',['20'])[0]),
                                               sort=q.get('sort',['recent'])[0]))
    if path=='/api/investigation':
     uid=q['id'][0];unit=store.case(uid)
     observation={key:unit[key] for key in ('unit_id','start','end','actor_ip','target_ip','ai')}
     return self.send({'observation':observation,'guidance':guidance.summarize(store,uid),'reviews':store.reviews(uid)})
    if path=='/api/unit':return self.send(store.case(q['id'][0]))
    if path=='/api/guidance':return self.send(guidance.summarize(store,q['id'][0]))
    if path=='/api/guidance/evidence':return self.send(guidance.evidence(store,q['id'][0],q['check'][0]))
    if path=='/api/flow':
     row=store.query('SELECT body FROM flows WHERE flow_id=?',(q['id'][0],));return self.send(json.loads(row[0]['body']))
    if path=='/api/event':
     row=store.query('SELECT body FROM events WHERE event_id=?',(q['id'][0],));return self.send(json.loads(row[0]['body']))
    if path=='/api/hunts':return self.send(store.query('SELECT hunt_id,unit_id,at FROM hunts ORDER BY at DESC'))
    if path=='/api/hunt':
     row=store.query('SELECT body FROM hunts WHERE hunt_id=?',(q['id'][0],));return self.send(json.loads(row[0]['body']))
    if path=='/api/feedback':
     return self.send(store.reviews(q['id'][0]) if 'id' in q else store.query('SELECT * FROM feedback ORDER BY id DESC'))
    self.send({'error':'Not found'},404)
   except (KeyError,IndexError,ValueError,sqlite3.Error) as e:self.send({'error':str(e)},400)
  def do_POST(self):
   origin=self.headers.get('Origin');allowed=['http://127.0.0.1:'+str(port),'http://localhost:'+str(port)]
   if origin and origin not in allowed:return self.send({'error':'Origin rejected'},403)
   try:
    n=int(self.headers.get('Content-Length','0'))
    if not 0<n<=1048576:raise ValueError('Invalid request size')
    v=json.loads(self.rfile.read(n));path=urlparse(self.path).path
    if path=='/api/hunt':return self.send(store.hunt(v['unit_id'],v['hypothesis'],v.get('analyst','Sinh viên thực nghiệm')))
    if path=='/api/query':return self.send({'rows':store.query(v['sql'],v.get('params',[]))})
    if path=='/api/feedback':return self.send(store.feedback(v['unit_id'],v['analyst'],v['verdict'],v['notes'],v.get('hypothesis','')))
    self.send({'error':'Not found'},404)
   except (KeyError,ValueError,sqlite3.Error) as e:self.send({'error':str(e)},400)
  def log_message(self,*args):pass
 key=key or os.getenv('TH_LAB_SSH_KEY')
 with ThreadingHTTPServer(('127.0.0.1',port),Handler) as server:
  stop=Event()
  worker=None
  if key:
   from .telemetry import follow
   worker=Thread(target=follow,args=(root,key),kwargs={'stop':stop},daemon=True)
   worker.start()
  print(json.dumps({'url':'http://127.0.0.1:'+str(port),'algorithm':'XGBoost','root':str(store.root.resolve())}),flush=True)
  try:
   server.serve_forever()
  finally:
   stop.set()
   if worker:
    worker.join(timeout=5)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--project',default=str(Path(__file__).parents[1]));p.add_argument('--port',type=int,default=8767);a=p.parse_args();serve(a.root,a.project,a.port)
