"""Queryable evidence store. Labels are independent evaluation metadata only."""
from pathlib import Path
import sqlite3,json,hashlib,base64,re,datetime,time,math
from contextlib import contextmanager

ACTIVITY_PAGE_SIZE = 50
WINDOWS_CLOCK_TOLERANCE_SECONDS = 60

def timestamp(v):
 try:return datetime.datetime.fromisoformat(v.replace('Z','+00:00')).timestamp()
 except (TypeError,ValueError,AttributeError):return None
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def stable(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
class Store:
 def __init__(self,root,project):
  self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.path=self.root/'evidence.sqlite';self.project=Path(project)
  with self.connection() as c:
   c.executescript('''CREATE TABLE IF NOT EXISTS flows(flow_id TEXT PRIMARY KEY,run_id TEXT,start REAL,src_ip TEXT,dst_ip TEXT,src_port INTEGER,dst_port INTEGER,score REAL,public_positive INTEGER,pcap_sha256 TEXT,source_row INTEGER,body TEXT);
CREATE INDEX IF NOT EXISTS flow_time ON flows(start,src_ip,dst_ip);
CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY,source TEXT,event_time REAL,collected_time REAL,event_type TEXT,host TEXT,src_ip TEXT,dst_ip TEXT,rule_id TEXT,rule_level INTEGER,process_guid TEXT,process_id TEXT,run_id TEXT,sha256 TEXT,offset INTEGER,body TEXT);
CREATE INDEX IF NOT EXISTS event_time ON events(event_time,source);
CREATE INDEX IF NOT EXISTS event_source_time ON events(source,event_time);
CREATE INDEX IF NOT EXISTS event_src_recent ON events(src_ip,event_time DESC,event_id DESC);
CREATE INDEX IF NOT EXISTS event_dst_recent ON events(dst_ip,event_time DESC,event_id DESC);
CREATE TABLE IF NOT EXISTS units(unit_id TEXT PRIMARY KEY,run_id TEXT,start REAL,end REAL,actor_ip TEXT,target_ip TEXT,score REAL,flow_count INTEGER,label INTEGER,scenario TEXT,body TEXT);
CREATE INDEX IF NOT EXISTS unit_recent ON units(start DESC,unit_id DESC);
CREATE INDEX IF NOT EXISTS unit_pair_time ON units(actor_ip,target_ip,start,end,unit_id);
CREATE TABLE IF NOT EXISTS artifacts(sha256 TEXT PRIMARY KEY,path TEXT,kind TEXT);
CREATE TABLE IF NOT EXISTS sensor_inputs(name TEXT PRIMARY KEY,sha256 TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY,unit_id TEXT,at TEXT,analyst TEXT,verdict TEXT,notes TEXT,hypothesis TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS feedback_unit_latest ON feedback(unit_id,id DESC);
CREATE TABLE IF NOT EXISTS hunts(hunt_id TEXT PRIMARY KEY,unit_id TEXT,at TEXT,body TEXT);
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT);''')
   if 'hypothesis' not in {row['name'] for row in c.execute('PRAGMA table_info(feedback)')}:
    c.execute('BEGIN IMMEDIATE')
    if 'hypothesis' not in {row['name'] for row in c.execute('PRAGMA table_info(feedback)')}:
     c.execute("ALTER TABLE feedback ADD COLUMN hypothesis TEXT NOT NULL DEFAULT ''")
 @contextmanager
 def connection(self):
  c=sqlite3.connect(self.path,timeout=30);c.row_factory=sqlite3.Row
  try:
   with c:yield c
  finally:c.close()
 def query(self,sql,params=()):
  if not sql.lstrip().lower().startswith(('select','with')):raise ValueError('Read-only SQL required')
  c=sqlite3.connect('file:'+self.path.as_posix()+'?mode=ro',uri=True,timeout=30);c.row_factory=sqlite3.Row
  try:return [dict(r) for r in c.execute(sql,params).fetchmany(1000)]
  finally:c.close()
 def recent_activity(self,source='',period='all',search='',scope='all',*,before=None,lookahead=False):
  periods={'all':None,'15m':900,'1h':3600,'24h':86400}
  if period not in periods or source not in ('','eve','archives','alerts') or scope not in ('all','lab') or len(search)>120:
   raise ValueError('Bộ lọc sự kiện không hợp lệ')
  filters=['event_time IS NOT NULL'];params=[]
  if periods[period] is not None:
   filters.append('event_time >= ?');params.append(time.time()-periods[period])
  if source:
   filters.append('source = ?');params.append(source)
  if before is not None:
   event_time,event_id=before
   if not math.isfinite(event_time) or not 1<=len(event_id)<=128:
    raise ValueError('Vị trí trang nhật ký không hợp lệ')
   filters.append('(event_time,event_id) < (?,?)');params.extend(before)
  if search.strip():
   filters.append("""instr(lower(
      source || ' ' || COALESCE(host,'') || ' ' || COALESCE(src_ip,'') || ' ' ||
      COALESCE(dst_ip,'') || ' ' || COALESCE(event_type,'') || ' ' || COALESCE(rule_id,'') || ' ' ||
      COALESCE(json_extract(body,'$.event.agent.ip'),'') || ' ' ||
      COALESCE(json_extract(body,'$.event.rule.description'),'') || ' ' ||
      COALESCE(json_extract(body,'$.event.full_log'),'') || ' ' ||
      COALESCE(json_extract(body,'$.event.http.url'),'')),lower(?)) > 0""")
   params.append(search.strip())
  where=' AND '.join(filters)
  limit=ACTIVITY_PAGE_SIZE+bool(lookahead)
  if scope=='lab':
   kali=json.loads((self.project/'lab/config.json').read_text(encoding='utf8'))['kali']
   # Each direction needs only one page of matches using its IP index.
   recent_ids=f"""
    SELECT * FROM (
     SELECT event_id,event_time FROM events WHERE src_ip=? AND {where}
     ORDER BY event_time DESC,event_id DESC LIMIT {limit}
    )
    UNION
    SELECT * FROM (
     SELECT event_id,event_time FROM events WHERE dst_ip=? AND {where}
     ORDER BY event_time DESC,event_id DESC LIMIT {limit}
    )
    ORDER BY event_time DESC,event_id DESC LIMIT {limit}
   """
   params=[kali,*params,kali,*params]
  else:
   recent_ids=f"""
    SELECT event_id,event_time FROM events WHERE {where}
    ORDER BY event_time DESC,event_id DESC LIMIT {limit}
   """
  return self.query("WITH recent_ids AS ("+recent_ids+"), recent AS ("+f"""
    SELECT event_id,event_time,source,host,src_ip,
           CASE WHEN source IN ('archives','alerts') AND event_time = collected_time
                AND CAST(strftime('%s',json_extract(body,'$.event.data.win.system.systemTime')) AS INTEGER)
                     > event_time + {WINDOWS_CLOCK_TOLERANCE_SECONDS}
                THEN 1 ELSE 0 END AS used_wazuh_time,
           COALESCE(NULLIF(dst_ip,''),CASE WHEN event_type='sshd'
                    THEN json_extract(body,'$.event.agent.ip') END) AS dst_ip,
           CASE WHEN event_type='sshd' THEN CAST(COALESCE(
                json_extract(body,'$.event.data.srcport'),
                substr(json_extract(body,'$.event.full_log'),instr(json_extract(body,'$.event.full_log'),' port ')+6)
           ) AS INTEGER) END AS ssh_src_port,
           event_type,rule_id,
           substr(COALESCE(
             CASE WHEN event_type='sshd' THEN json_extract(body,'$.event.full_log') END,
             json_extract(body,'$.event.alert.signature'),
             json_extract(body,'$.event.rule.description'),
             json_extract(body,'$.event.data.win.eventdata.image'),
             json_extract(body,'$.event.http.url'),
             json_extract(body,'$.event.full_log'),''
           ),1,200) AS message
    FROM recent_ids JOIN events USING(event_id,event_time)
   )
   SELECT r.*,u.unit_id,u.score AS window_score
   FROM recent r
   LEFT JOIN units u ON u.unit_id=COALESCE((
    SELECT match.unit_id FROM flows f JOIN units match
      ON match.actor_ip=f.src_ip AND match.target_ip=f.dst_ip
      AND match.start<=f.start AND match.end>f.start AND match.unit_id LIKE 'sensor-stateful-%'
    WHERE r.ssh_src_port>0 AND f.src_port=r.ssh_src_port AND f.dst_port=22
      AND f.src_ip=r.src_ip AND f.dst_ip=r.dst_ip AND f.start BETWEEN r.event_time-123 AND r.event_time
      AND json_extract(f.body,'$.protocol')=6
      AND f.start+json_extract(f.body,'$.duration_s')+3>=r.event_time
    ORDER BY f.start DESC LIMIT 1
   ),(
    SELECT MIN(match.unit_id) FROM units match
    WHERE r.src_ip <> '' AND r.dst_ip <> '' AND r.src_ip <> r.dst_ip
      AND match.start<=r.event_time AND match.end>r.event_time
      AND ((match.actor_ip=r.src_ip AND match.target_ip=r.dst_ip)
        OR (match.actor_ip=r.dst_ip AND match.target_ip=r.src_ip))
    HAVING COUNT(*)=1
   ))
   ORDER BY r.event_time DESC,r.event_id DESC
  """,params)
 def import_sources(self,folder,*,register_artifacts=True):
  folder=Path(folder);total=0
  for source in ['eve','archives','alerts']:
   p=folder/(source+'.jsonl')
   if not p.exists():continue
   with self.connection() as c,p.open(encoding='utf8') as f:
    for line in f:
     r=json.loads(line);raw=base64.b64decode(r['raw_base64'],validate=True)
     if hashlib.sha256(raw).hexdigest()!=r['sha256'] or json.loads(raw)!=r['event']:raise ValueError('Raw evidence integrity failure')
     e=r['event'];data=e.get('data',{});win=data.get('win',{});sys=win.get('system',{});ed=win.get('eventdata',{})
     collected=timestamp(e.get('timestamp'));et=timestamp(sys.get('systemTime')) or collected
     # Wazuh's manager clock is independent of a Windows endpoint running fast.
     # The original endpoint timestamp remains in the verified log body.
     if source in ('archives','alerts') and sys and collected is not None and et > collected + WINDOWS_CLOCK_TOLERANCE_SECONDS:
      et=collected
     if source=='eve' and e.get('event_type')=='flow':et=timestamp(e.get('flow',{}).get('start')) or et
     if data.get('audit'):
      audit_time=re.search(r'audit\((\d+(?:\.\d+)?):',e.get('full_log',''))
      if audit_time:et=float(audit_time.group(1))
     provider='Sysmon' if sys.get('providerName')=='Microsoft-Windows-Sysmon' else 'Windows'
     typ=e.get('event_type') or (provider+' '+str(sys.get('eventID')) if win else e.get('decoder',{}).get('name','log'))
     src=e.get('src_ip') or ed.get('sourceIp') or data.get('srcip','');dst=e.get('dest_ip') or ed.get('destinationIp') or data.get('dstip','')
     host=sys.get('computer') or e.get('agent',{}).get('name','sensor' if source=='eve' else '')
     rule=e.get('rule',{});ids=re.findall(r'TH3-[A-Za-z0-9-]+',stable(e));run_id=ids[0] if ids else ''
     # Filter controller management processes at investigation time, never by source labels.
     eid=hashlib.sha256((source+':'+str(r.get('inode'))+':'+str(r['offset'])+':'+r['sha256']).encode()).hexdigest()
     cur=c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(eid,source,et,collected,typ,host,src,dst,str(rule.get('id','')),int(rule.get('level',0)),ed.get('processGuid',''),str(ed.get('processId','')),run_id,r['sha256'],r['offset'],stable(r)))
     total+=cur.rowcount
     c.execute('UPDATE events SET event_type=?,event_time=? WHERE event_id=? AND (event_type<>? OR event_time<>?)',(typ,et,eid,typ,et))
    if register_artifacts:
     sha=hashlib.sha256(p.read_bytes()).hexdigest();c.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?)',(sha,str(p.resolve()),source))
  return total
 def import_run(self,run,*,model=None,windows_for_flows=None):
  from .engine import FlowModel,case_score
  run=Path(run);model=model or FlowModel(self.project);flows=[];captured={};counts={}
  for m in sorted(run.glob('*-captures.json')):
   for capture in json.loads(m.read_text()):
    csv=run/capture['csv'];pcap=run/capture['pcap']
    if hashlib.sha256(pcap.read_bytes()).hexdigest()!=capture['pcap_sha256'] or hashlib.sha256(csv.read_bytes()).hexdigest()!=capture['csv_sha256']:raise ValueError('Capture hash mismatch')
    rows=model.csv(csv,capture['pcap_sha256']);flows.extend(rows);captured[capture['pcap_sha256']]=str(pcap.resolve())
    with self.connection() as c:
     for f in rows:c.execute('INSERT OR IGNORE INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(f['flow_id'],run.name,f['start'],f['src_ip'],f['dst_ip'],f['src_port'],f['dst_port'],f['score'],int(f['public_positive']),f['pcap_sha256'],f['source_row'],stable(f)))
     for p,kind in [(csv,'features_csv'),(pcap,'pcap')]:c.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?)',(hashlib.sha256(p.read_bytes()).hexdigest(),str(p.resolve()),kind))
  windows=[(p.name,[json.loads(line) for line in p.read_text(encoding='utf8').splitlines()])
           for p in [*run.glob('*-ground-truth.jsonl'),*run.glob('*-windows.jsonl')]]
  if windows_for_flows is not None:
   windows.append(('sensor',windows_for_flows(flows,run.name)))
  for origin,units in windows:
   with self.connection() as c:
    for u in units:
     scored=case_score(u,flows);body={**u,'ai':scored,'imported_at':utc(),'model_sha256':model.hash}
     c.execute('INSERT OR REPLACE INTO units VALUES(?,?,?,?,?,?,?,?,?,?,?)',(u['unit_id'],run.name,u['start'],u['end'],u['actor_ip'],u['target_ip'],scored['score'],scored['observed_flows'],u.get('label'),u['scenario'],stable(body)))
   counts[origin]=len(units)
  with self.connection() as c:
   values=[('algorithm','XGBoost'),('model_sha256',model.hash),('features',model.features),('active_run',run.name)]
   if (run/'priority-policy.json').exists():values.append(('priority_policy',json.loads((run/'priority-policy.json').read_text())))
   for k,v in values:c.execute('INSERT OR REPLACE INTO metadata VALUES(?,?)',(k,stable(v)))
  return {'run':run.name,'flows':len(flows),'units':counts,'model_sha256':model.hash,'pcaps':captured}
 def sensor_inputs(self):
  with self.connection() as c:
   return dict(c.execute('SELECT name,sha256 FROM sensor_inputs').fetchall())
 def import_sensor_batch(self,run,model,captures,state,windows_for_flows):
  from .engine import case_score
  csv=run/'flows.csv'
  csv_hash=hashlib.sha256(csv.read_bytes()).hexdigest()
  hashes={**self.sensor_inputs(),**{name:info['sha256'] for name,info in captures.items()}}
  flows=model.csv(csv,csv_hash,capture_hashes=hashes)
  flow_ends={f['flow_id']:f['start']+f['duration_s']+3 for f in flows}
  windows=windows_for_flows(flows,'sensor-stateful')
  with self.connection() as c:
   for name,info in captures.items():
    c.execute('INSERT INTO sensor_inputs VALUES (?,?)',(name,info['sha256']))
    c.execute('INSERT OR REPLACE INTO artifacts VALUES (?,?,?)',(info['sha256'],str(info['path']),'pcap'))
   if flows:
    c.execute('INSERT OR REPLACE INTO artifacts VALUES (?,?,?)',(csv_hash,str(csv.resolve()),'features_csv'))
   for flow in flows:
    c.execute('INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
              (flow['flow_id'],run.name,flow['start'],flow['src_ip'],flow['dst_ip'],
               flow['src_port'],flow['dst_port'],flow['score'],int(flow['public_positive']),
               flow['pcap_sha256'],flow['source_row'],stable(flow)))
   for unit in windows:
    scored=case_score(unit,flows)
    evidence_end=max(unit['end'],*(flow_ends[f] for f in scored['flow_ids']))
    previous=c.execute('SELECT body FROM units WHERE unit_id=?',(unit['unit_id'],)).fetchone()
    if previous:
     old=json.loads(previous['body'])
     before=old['ai']
     evidence_end=max(evidence_end,old.get('evidence_end',unit['end']))
     scored['flow_ids']=before['flow_ids']+scored['flow_ids']
     scored['observed_flows']=len(scored['flow_ids'])
     scored['score']=max(before['score'],scored['score'])
    body={**unit,'evidence_end':evidence_end,'ai':scored,'imported_at':utc(),'model_sha256':model.hash}
    c.execute('INSERT OR REPLACE INTO units VALUES(?,?,?,?,?,?,?,?,?,?,?)',
              (unit['unit_id'],run.name,unit['start'],unit['end'],unit['actor_ip'],unit['target_ip'],
               scored['score'],scored['observed_flows'],unit['label'],unit['scenario'],stable(body)))
   values=[('stateful_sensor',state)]
   if flows:
    values.extend([('algorithm','XGBoost'),('model_sha256',model.hash),('features',model.features),('active_run',run.name)])
   for key,value in values:
    c.execute('INSERT OR REPLACE INTO metadata VALUES (?,?)',(key,stable(value)))
 def metadata(self):return {r['key']:json.loads(r['value']) for r in self.query('SELECT * FROM metadata')}
 def overview_summary(self):
  metadata=self.metadata()
  sources=self.query("""WITH sources(source) AS (VALUES ('eve'),('archives'),('alerts'))
   SELECT source,(SELECT event_time FROM events WHERE events.source=sources.source
                  ORDER BY event_time DESC LIMIT 1) AS last FROM sources""")
  counts=self.query('SELECT (SELECT COUNT(*) FROM units) AS units,(SELECT COUNT(*) FROM feedback) AS feedback')[0]
  return {'metadata':metadata,'counts':counts,'sources':sources,'active_run':metadata.get('active_run')}
 def source_summary(self):
  return self.query('SELECT source,COUNT(*) n,MIN(event_time) first,MAX(event_time) last FROM events GROUP BY source')
 def case(self,uid):
  rs=self.query('SELECT body FROM units WHERE unit_id=?',(uid,))
  if not rs:raise KeyError(uid)
  return json.loads(rs[0]['body'])
 def investigation_list(self,search='',status='all',offset=0,limit=20,sort='recent'):
  if status not in ('all','priority','reviewed','unreviewed') or sort not in ('recent','score') or offset<0 or not 1<=limit<=100:
   raise ValueError('Bộ lọc hồ sơ không hợp lệ')
  threshold=(self.metadata().get('priority_policy') or {}).get('threshold')
  checked="EXISTS (SELECT 1 FROM feedback f WHERE f.unit_id=u.unit_id)"
  filters=['1'];params=[]
  if search.strip():
   filters.append("instr(lower(u.unit_id || ' ' || COALESCE(u.actor_ip,'') || ' ' || COALESCE(u.target_ip,'')),lower(?))>0")
   params.append(search.strip())
  if status=='priority':
   filters.extend(('u.score > ?','NOT '+checked));params.append(threshold)
  elif status=='reviewed':
   filters.append(checked)
  elif status=='unreviewed':
   filters.append('NOT '+checked)
  order='u.score DESC, u.start DESC, u.unit_id DESC' if sort=='score' else 'u.start DESC, u.unit_id DESC'
  rows=self.query("""
   SELECT u.unit_id,u.start,u.end,u.actor_ip,u.target_ip,u.score,u.flow_count,
          (SELECT f.verdict FROM feedback f WHERE f.unit_id=u.unit_id ORDER BY f.id DESC LIMIT 1) AS verdict
   FROM units u WHERE """+' AND '.join(filters)+"""
   ORDER BY """+order+" LIMIT ? OFFSET ?",(*params,limit+1,offset))
  return {'rows':rows[:limit],'has_more':len(rows)>limit,'threshold':threshold}
 def reviews(self,uid):
  return self.query('SELECT at,analyst,verdict,notes,hypothesis FROM feedback WHERE unit_id=? ORDER BY id DESC LIMIT 50',(uid,))
 def hunt(self,uid,hypothesis,analyst='Sinh viên thực nghiệm'):
  t=time.perf_counter();u=self.case(uid);start=u['start'];end=u['end'];pair=[u['actor_ip'],u['target_ip']]
  qs=[('flows','SELECT flow_id,start,src_ip,dst_ip,src_port,dst_port,score,public_positive,pcap_sha256,source_row FROM flows WHERE start>=? AND start<? AND ((src_ip=? AND dst_ip=?) OR (src_ip=? AND dst_ip=?)) ORDER BY start',(start,end,*pair,*pair[::-1])),
   ('network_events','SELECT event_id,source,event_time,event_type,src_ip,dst_ip,rule_id,rule_level,body FROM events WHERE source=\'eve\' AND event_time>=? AND event_time<? AND ((src_ip=? AND dst_ip=?) OR (src_ip=? AND dst_ip=?)) ORDER BY event_time',(start,end,*pair,*pair[::-1])),
   ('endpoint_events','SELECT event_id,source,event_time,collected_time,event_type,host,rule_id,rule_level,process_guid,process_id,body FROM events WHERE source IN (\'archives\',\'alerts\') AND event_time>=? AND event_time<? AND (body LIKE ? OR body LIKE ? OR body LIKE ?) ORDER BY event_time',(start-.25,end+1,'%'+uid+'%','%'+u['actor_ip']+'%','%'+u['target_ip']+'%'))]
  result={'hunt_id':'HUNT-'+uid,'unit_id':uid,'hypothesis':hypothesis,'analyst':analyst,'created_at':utc(),'window_utc':[u['start_utc'],u['end_utc']],'ai':u['ai'],'automated_only':True,'queries':[],'evidence':{}}
  for name,sql,params in qs:
   rows=self.query(sql,params);result['queries'].append({'name':name,'sql':sql,'params':params,'rows':len(rows)})
   result['evidence'][name]=rows
  seed=result['evidence']['endpoint_events'];guids=set()
  for row in seed:
   e=json.loads(row['body'])['event'];ed=e.get('data',{}).get('win',{}).get('eventdata',{})
   if 'powershell.exe' in ed.get('image','').lower() and uid in ed.get('commandLine','') and ed.get('processGuid'):guids.add(ed['processGuid'])
  pivots=[('audit_file_pivot',"SELECT event_id,source,event_time,event_type,host,rule_id,body FROM events WHERE source='archives' AND event_time>=? AND event_time<? AND (json_extract(body,'$.event.data.audit.key')='th_lab_file' OR json_extract(body,'$.event.syscheck.path')='/opt/th-lab/watch/actions.jsonl') ORDER BY event_time",(start-.25,end+1))]
  # Expand to child ProcessGuids before looking for connections and file events.
  frontier=set(guids);expanded=set()
  for depth in range(2):
   following=set()
   for guid in sorted(frontier-expanded)[:32]:
    sql="SELECT event_id,source,event_time,event_type,host,process_guid,process_id,body FROM events WHERE source='archives' AND event_time>=? AND event_time<? AND body LIKE ? ORDER BY event_time";params=(start-.25,end+1,'%'+guid+'%')
    pivots.append(('process_guid_pivot_'+str(depth+1)+'_'+guid,sql,params));expanded.add(guid)
    for row in self.query(sql,params):
     ed=json.loads(row['body'])['event'].get('data',{}).get('win',{}).get('eventdata',{})
     if ed.get('processGuid'):following.add(ed['processGuid'])
   frontier=following
  pivots.append(('unalerted_sysmon',"SELECT a.event_id,a.event_time,a.event_type,a.process_guid,a.body FROM events a WHERE a.source='archives' AND a.event_time>=? AND a.event_time<? AND a.event_type IN ('Sysmon 1','Sysmon 3','Sysmon 11') AND NOT EXISTS (SELECT 1 FROM events b WHERE b.source='alerts' AND json_extract(b.body,'$.event.data.win.system.computer')=json_extract(a.body,'$.event.data.win.system.computer') AND json_extract(b.body,'$.event.data.win.system.channel')=json_extract(a.body,'$.event.data.win.system.channel') AND json_extract(b.body,'$.event.data.win.system.eventRecordID')=json_extract(a.body,'$.event.data.win.system.eventRecordID')) ORDER BY a.event_time",(start-.25,end+1)))
  for name,sql,params in pivots:
   rows=self.query(sql,params);result['queries'].append({'name':name,'sql':sql,'params':params,'rows':len(rows)});result['evidence'][name]=rows
  result['automation_seconds']=time.perf_counter()-t
  result['limitations']=['Kết quả truy vấn chỉ là các bằng chứng ứng viên; cần kiểm tra ProcessGuid, thời gian và cặp IP trước khi liên kết.','Điểm AI không xác nhận việc khai thác thành công; nhãn thực nghiệm chỉ dùng đối chiếu sau điều tra.']
  result['analyst_conclusion']='Chưa rà soát'
  with self.connection() as c:c.execute('INSERT OR REPLACE INTO hunts VALUES(?,?,?,?)',(result['hunt_id'],uid,utc(),stable(result)))
  out=self.root/'hunts';out.mkdir(exist_ok=True);(out/(result['hunt_id']+'.json')).write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
  return result
 def feedback(self,uid,analyst,verdict,notes,hypothesis=''):
  self.case(uid)
  if verdict not in ('controlled_scenario','confirmed_threat','benign','insufficient_evidence'):
   raise ValueError('Kết luận không hợp lệ')
  if not all(isinstance(value,str) for value in (analyst,notes,hypothesis)) or not analyst.strip() or not notes.strip():
   raise ValueError('Cần có tên người phân tích và căn cứ kết luận')
  review={'unit_id':uid,'at':utc(),'analyst':analyst.strip(),'verdict':verdict,'notes':notes.strip(),'hypothesis':hypothesis.strip()}
  with self.connection() as c:
   c.execute('INSERT INTO feedback(unit_id,at,analyst,verdict,notes,hypothesis) VALUES(:unit_id,:at,:analyst,:verdict,:notes,:hypothesis)',review)
  p=self.root/'feedback.jsonl'
  with p.open('a',encoding='utf8') as f:f.write(stable(review)+'\n')
  return {'stored':True,'retrained':False}
