"""Capture actual sensor traffic and infer without reading scenario labels."""
from pathlib import Path
import argparse,getpass,json,datetime,time,hashlib,shlex,os,paramiko
from .store import Store
from .engine import FlowModel
from .collect import collect
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--key',required=True);p.add_argument('--seconds',type=int,default=30);p.add_argument('--cycles',type=int,default=1);p.add_argument('--evidence-wait',type=int,default=35);a=p.parse_args()
 if not 10<=a.seconds<=300:raise ValueError('Capture duration must be 10..300 seconds')
 root=Path(a.root).resolve();project=Path(__file__).parents[1];db=Store(root,project);model=FlowModel(project);pw=getpass.getpass('Sensor sudo password (hidden, memory only): ')
 c=paramiko.SSHClient();c.load_host_keys(str(Path.home()/'.ssh/known_hosts'));c.set_missing_host_key_policy(paramiko.RejectPolicy());c.connect('203.0.113.2',username='labuser',key_filename=a.key,look_for_keys=False,allow_agent=False,timeout=12)
 def cmd(s,sudo=False):
  if sudo:s='sudo -S -p "" -- bash -c '+shlex.quote(s)
  i,o,e=c.exec_command(s,timeout=90)
  if sudo:i.write(pw+'\n');i.flush()
  out=o.read().decode();err=e.read().decode();rc=o.channel.recv_exit_status()
  if rc:raise RuntimeError(err.replace(pw,'[REDACTED]'))
  return out
 def save(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2),encoding='utf8')
 def get(remote,p):
  with c.open_sftp() as s:s.get(remote,str(p))
 n=0
 try:
  while a.cycles==0 or n<a.cycles:
   stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ');name=stamp+'-passive-live';dest=root/'operations'/name;dest.mkdir(parents=True,exist_ok=False)
   save(dest/'protocol.json',{'origin':'passive_sensor_capture_without_labels','model_sha256':model.hash,'seconds':a.seconds,'labels_read':False,'flow_timeout_us':120000000,'activity_timeout_us':5000000})
   started=json.loads(cmd('python3 /home/labuser/thesis-cic/capture.py start '+name,True));save(dest/'capture-start.json',started)
   print(json.dumps({'capture_started':name,'seconds':a.seconds,'labels_read':False}),flush=True)
   try:time.sleep(a.seconds)
   finally:stopped=json.loads(cmd('python3 /home/labuser/thesis-cic/capture.py stop '+name,True));save(dest/'capture-stop.json',stopped)
   pcap=dest/(name+'.pcap');get(stopped['capture'],pcap);pcapsha=hashlib.sha256(pcap.read_bytes()).hexdigest();remote='/home/labuser/thesis-cic/'+name+'.csv';t=time.perf_counter()
   out=cmd('cd /home/labuser/thesis-cic && LD_LIBRARY_PATH=$PWD/lib java -Xmx256m -Djava.library.path=lib -Dorg.slf4j.simpleLogger.defaultLogLevel=error -cp "classes:lib/*" CicCli '+shlex.quote(stopped['capture'])+' '+shlex.quote(remote));elapsed=time.perf_counter()-t
   csv=dest/(name+'.csv');get(remote,csv);flows=model.csv(csv,pcapsha)
   save(dest/'live-captures.json',[{'capture':name,'pcap':pcap.name,'pcap_sha256':pcapsha,'csv':csv.name,'csv_sha256':hashlib.sha256(csv.read_bytes()).hexdigest(),'extraction_s':elapsed,'extractor_output':out,'capture_metadata':stopped,'flows':len(flows)}])
   windows={}
   for flow in flows:
    pair={flow['src_ip'],flow['dst_ip']}
    if '192.0.2.50' not in pair:continue
    other=next((ip for ip in pair if ip.startswith('198.51.100.')),None)
    if not other:continue
    start=int(flow['start']//20)*20;uid='LIVE-'+stamp+'-'+str(start)+'-'+other.rsplit('.',1)[1]
    windows[uid]={'unit_id':uid,'start':start,'end':start+20,'start_utc':datetime.datetime.fromtimestamp(start,datetime.timezone.utc).isoformat(),'end_utc':datetime.datetime.fromtimestamp(start+20,datetime.timezone.utc).isoformat(),'actor_ip':'192.0.2.50','target_ip':other,'phase':'live','scenario':'unlabeled_live','label':None,'origin':'passive_capture_no_scenario_label_read'}
   with (dest/'live-windows.jsonl').open('w',encoding='utf8') as f:
    for u in windows.values():f.write(json.dumps(u)+'\n')
   imported=db.import_run(dest);save(dest/'import.json',imported)
   if a.evidence_wait:print(json.dumps({'inference_complete':len(flows),'windows':len(windows),'collecting_logs_after_s':a.evidence_wait}),flush=True);time.sleep(a.evidence_wait)
   folder=root/'raw'/name;collect(folder,a.key,started['started']-1,time.time());db.import_sources(folder)
   saved=[];policy=db.metadata().get('priority_policy') or {};threshold=policy.get('threshold',.71)
   for u in windows.values():
    v=db.case(u['unit_id'])
    if v['ai']['score'] is not None and v['ai']['score']>threshold:saved.append(db.hunt(u['unit_id'],'Kiểm tra hoạt động của cặp IP được ưu tiên từ lưu lượng đang quan sát; chưa có nhãn đối chiếu.')['hunt_id'])
   save(dest/'run-complete.json',{'at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'flows':len(flows),'windows':len(windows),'labels_read':False,'hunts_created':saved,'model_sha256':model.hash});print(json.dumps({'complete':str(dest),'flows':len(flows),'windows':len(windows),'hunts':saved}),flush=True);n+=1
 finally:c.close()
if __name__=='__main__':main()
