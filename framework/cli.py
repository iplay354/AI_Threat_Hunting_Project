from pathlib import Path
import argparse,json,datetime,sys
if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf8')
from .store import Store
from .collect import collect
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--project',default=str(Path(__file__).parents[1]));sub=p.add_subparsers(dest='action',required=True)
 s=sub.add_parser('import-run');s.add_argument('run')
 s=sub.add_parser('collect');s.add_argument('--key',required=True);s.add_argument('--start',type=float,required=True);s.add_argument('--end',type=float,default=None)
 s=sub.add_parser('hunt');s.add_argument('unit_id');s.add_argument('--hypothesis',required=True)
 s=sub.add_parser('query');s.add_argument('sql')
 a=p.parse_args();db=Store(a.root,a.project)
 if a.action=='import-run':out=db.import_run(a.run)
 elif a.action=='collect':
  folder=Path(a.root)/'raw'/datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ');m=collect(folder,a.key,a.start,a.end or datetime.datetime.now(datetime.timezone.utc).timestamp());out={'manifest':m,'imported_events':db.import_sources(folder)}
 elif a.action=='hunt':out=db.hunt(a.unit_id,a.hypothesis)
 else:out=db.query(a.sql)
 print(json.dumps(out,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
