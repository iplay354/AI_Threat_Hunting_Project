"""Collect allowlisted lab sources using pre-authorized SSH and pinned host keys."""
from pathlib import Path
import json,paramiko,hashlib,base64,datetime
HOSTS={'sensor':('203.0.113.2','labuser'),'wazuh':('203.0.113.100','labuser')}
def collect(destination,key,start,end):
 destination=Path(destination);destination.mkdir(parents=True,exist_ok=True);manifest=[]
 for source,host in [('eve','sensor'),('archives','wazuh'),('alerts','wazuh')]:
  c=paramiko.SSHClient();c.load_host_keys(str(Path.home()/'.ssh/known_hosts'));c.set_missing_host_key_policy(paramiko.RejectPolicy())
  c.connect(HOSTS[host][0],username=HOSTS[host][1],key_filename=str(key),look_for_keys=False,allow_agent=False,timeout=12)
  path=destination/(source+'.jsonl');offset=0;count=0;pages=[]
  try:
   with path.open('w',encoding='utf8') as f:
    while True:
     i,o,e=c.exec_command('sudo -n /usr/local/bin/thlab-export',timeout=90)
     i.write(json.dumps({'source':source,'start':start,'end':end,'offset':offset,'limit':20000}));i.channel.shutdown_write()
     data=o.read();error=e.read().decode();rc=o.channel.recv_exit_status()
     if rc:raise RuntimeError(host+': '+error)
     page=json.loads(data)
     for record in page['records']:
      if 'raw_base64' not in record:raise ValueError('Verified exporter version 2 is required')
      raw=base64.b64decode(record['raw_base64'],validate=True)
      if hashlib.sha256(raw).hexdigest()!=record['sha256'] or json.loads(raw)!=record['event']:raise ValueError('Source byte verification failed')
      f.write(json.dumps(record,ensure_ascii=False,separators=(',',':'))+'\n');count+=1
     pages.append({k:v for k,v in page.items() if k!='records'})
     nxt=page['next_offset']
     if nxt<=offset or len(page['records'])<20000:break
     offset=nxt
   manifest.append({'source':source,'host':HOSTS[host][0],'file':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'records':count,'start':start,'end':end,'pages':pages})
  finally:c.close()
 (destination/'manifest.json').write_text(json.dumps({'at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'sources':manifest},indent=2),encoding='utf8')
 return manifest
