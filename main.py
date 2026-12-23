"""PyCharm entry point for the XGBoost Threat Hunting framework."""
from pathlib import Path
import argparse,os,sys,datetime,shutil
for k in ['OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS']:os.environ.setdefault(k,'1')
P=Path(__file__).resolve().parent
if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf8')
def main():
 p=argparse.ArgumentParser(description='Framework AI hỗ trợ Threat Hunting')
 actions=['serve','prepare','train','download','import-evidence','monitor']
 p.add_argument('action',choices=[*actions,'live'],metavar='{'+','.join(actions)+'}',nargs='?',default='serve',
                help='serve mở dashboard và tự nhận dữ liệu nếu có khóa. monitor chỉ nhận dữ liệu, không mở dashboard.')
 p.add_argument('--root',default=str(P/'runtime/xgb'));p.add_argument('--key',default=os.getenv('TH_LAB_SSH_KEY'));p.add_argument('--port',type=int,default=8767);p.add_argument('--cycles',type=int,default=0);p.add_argument('--training-output');a=p.parse_args()
 if a.action=='serve':
  from framework.server import serve
  serve(a.root,P,a.port,a.key)
 elif a.action=='prepare':
  from framework.training import prepare
  prepare(P)
 elif a.action=='train':
  from framework.training import train
  dest=Path(a.training_output) if a.training_output else P/'experiments'/('training-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
  dest.mkdir(parents=True,exist_ok=False);(dest/'data/processed').mkdir(parents=True);(dest/'reports').mkdir()
  shutil.copy2(P/'data/processed/sample.pkl',dest/'data/processed/sample.pkl');shutil.copy2(P/'reports/dataset.json',dest/'reports/dataset.json');train(dest);print('Mô hình mới lưu tại '+str(dest)+'. Mô hình vận hành đóng băng không thay đổi.')
 elif a.action=='download':
  from scripts.download_dataset import main as download
  download(P)
 elif a.action=='import-evidence':
  from framework.store import Store
  db=Store(a.root,P)
  for folder in sorted((P/'experiments/source_snapshots').iterdir()):
   if folder.is_dir():db.import_sources(folder)
  for run in sorted((P/'experiments').iterdir()):
   if run.is_dir() and (run/'protocol.json').exists():db.import_run(run)
  for run in sorted((P/'experiments/passive_live').iterdir()):
   if run.is_dir() and (run/'run-complete.json').exists():db.import_run(run)
  print('Đã nhập dữ liệu và chấm lại bằng mô hình đóng băng. Chạy python main.py serve để mở giao diện.')
 else:
  if not a.key:p.error('Cần --key hoặc biến TH_LAB_SSH_KEY')
  if a.cycles<0:p.error('--cycles phải từ 0 trở lên')
  from framework.telemetry import follow
  follow(a.root,a.key,cycles=a.cycles)
if __name__=='__main__':main()
