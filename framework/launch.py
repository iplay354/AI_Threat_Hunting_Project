"""Start the local dashboard without a visible helper window."""
from pathlib import Path
import subprocess,sys,json,argparse,time,urllib.request
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--port',type=int,default=8767);a=p.parse_args();root=Path(a.root).resolve();root.mkdir(parents=True,exist_ok=True)
 url='http://127.0.0.1:'+str(a.port)
 try:
  with urllib.request.urlopen(url+'/api/health',timeout=2) as r:h=json.load(r)
  if h.get('algorithm')=='XGBoost' and h.get('root')==str(root):print(json.dumps({'already_running':True,'url':url}));return
  raise RuntimeError('Port belongs to a different service; do not replace it')
 except urllib.error.URLError:pass
 flags=subprocess.CREATE_NO_WINDOW|subprocess.CREATE_BREAKAWAY_FROM_JOB if sys.platform=='win32' else 0
 with (root/'server.log').open('ab',buffering=0) as f:
  process=subprocess.Popen([sys.executable,'-m','framework.server','--root',str(root),'--port',str(a.port)],cwd=Path(__file__).parents[1],stdin=subprocess.DEVNULL,stdout=f,stderr=f,creationflags=flags)
 (root/'server-process.json').write_text(json.dumps({'pid':process.pid,'url':url},indent=2),encoding='utf8')
 time.sleep(1);print(json.dumps({'pid':process.pid,'initial_exit':process.poll(),'url':url}))
if __name__=='__main__':main()
