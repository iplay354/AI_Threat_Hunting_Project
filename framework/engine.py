"""Strict mapping from pinned Java CICFlowMeter fields to the fitted model."""
from pathlib import Path
import os
for _k in ['OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS']:os.environ.setdefault(_k,'1')
import hashlib,json,time,csv,math
import numpy as np
import xgboost as xgb

ALIASES={'Dst Port':'Destination Port','Src IP':'Source IP','Dst IP':'Destination IP','Src Port':'Source Port','Total Fwd Packet':'Total Fwd Packets','Total Bwd packets':'Total Backward Packets','Total Length of Fwd Packet':'Total Length of Fwd Packets','Total Length of Bwd Packet':'Total Length of Bwd Packets','Fwd Seg Size Min':'min_seg_size_forward','FWD Init Win Bytes':'Init_Win_bytes_forward','Bwd Init Win Bytes':'Init_Win_bytes_backward','Packet Length Min':'Min Packet Length','Packet Length Max':'Max Packet Length','Fwd Segment Size Avg':'Avg Fwd Segment Size','Bwd Segment Size Avg':'Avg Bwd Segment Size'}
class FlowModel:
 def __init__(self,project):
  self.directory=Path(project)/'models/sampled_stratified';self.schema=json.loads((self.directory/'schema.json').read_text(encoding='utf8'))
  self.hash=hashlib.sha256((self.directory/'model.json').read_bytes()).hexdigest()
  if self.hash!=self.schema['model_sha256']:raise ValueError('Model SHA-256 mismatch')
  self.model=xgb.XGBClassifier(n_jobs=2);self.model.load_model(self.directory/'model.json')
  self.features=self.schema['features']
 def transform(self,records):
  vectors=[];missing=[]
  for r in records:
   if set(r)!=set(self.features):raise ValueError('Exact feature names required; no implicit zero padding')
   row=[];nulls=[]
   for name in self.features:
    value=r[name]
    if value is None or not math.isfinite(float(value)):nulls.append(name);row.append(float('nan'))
    else:row.append(float(value))
   vectors.append(row);missing.append(nulls)
  a=np.asarray(vectors,dtype=np.float64);a=np.where(np.isnan(a),np.asarray(self.schema['medians']),a)
  return ((a-np.asarray(self.schema['mean']))/np.asarray(self.schema['scale'])).astype(np.float32),missing
 def score(self,records):
  if not records:return []
  started=time.perf_counter();x,missing=self.transform(records);scores=self.model.predict_proba(x)[:,1]
  contributions=self.model.get_booster().predict(xgb.DMatrix(x),pred_contribs=True)
  margin=self.model.get_booster().predict(xgb.DMatrix(x),output_margin=True)
  error=float(np.max(np.abs(contributions.sum(axis=1)-margin)))
  if error>1e-4:raise RuntimeError('SHAP margin reconstruction failed')
  elapsed=time.perf_counter()-started;out=[]
  for i,s in enumerate(scores):
   top=np.argsort(np.abs(contributions[i,:-1]))[::-1][:5]
   out.append({'score':float(s),'public_threshold':self.schema['threshold'],'public_positive':bool(s>=self.schema['threshold']),'model_sha256':self.hash,'missing_imputed':missing[i],'shap_margin_error':error,'batch_inference_s':elapsed,'explanations':[{'feature':self.features[j],'value':records[i][self.features[j]],'contribution_log_odds':float(contributions[i,j])} for j in top]})
  return out
 def csv(self,path,pcap_sha256,*,capture_hashes=None):
  path=Path(path);rows=[]
  with path.open(encoding='utf-8-sig',newline='') as f:
   reader=csv.DictReader(f)
   mapped={ALIASES.get(k,k) for k in reader.fieldnames or []}
   absent=set(self.features)-mapped
   if absent:raise ValueError('Extractor fields absent: '+repr(sorted(absent)))
   for i,raw in enumerate(reader):
    r={ALIASES.get(k,k):v for k,v in raw.items()}
    vals={k:float(r[k]) if r[k].strip() and math.isfinite(float(r[k])) else None for k in self.features}
    row={'flow_id':hashlib.sha256((pcap_sha256+':'+str(i)).encode()).hexdigest(),'source_row':i+2,'pcap_sha256':pcap_sha256,'src_ip':r['Source IP'],'dst_ip':r['Destination IP'],'src_port':int(r['Source Port']),'dst_port':int(r['Destination Port']),'protocol':int(r['Protocol']),'start':int(r['Capture Start Epoch Us'])/1e6,'duration_s':float(r['Flow Duration'])/1e6,'features':vals}
    if capture_hashes is not None:
     names=r['Capture Files'].split('|')
     hashes=[capture_hashes[name] for name in names]
     row.update(pcap_sha256=hashes[0],capture_files=names,pcap_sha256s=hashes,features_csv_sha256=pcap_sha256)
    rows.append(row)
  results=self.score([r['features'] for r in rows])
  return [{**r,**v} for r,v in zip(rows,results)]
def case_flows(unit,flows):
 return [f for f in flows if unit['start']<=f['start']<unit['end'] and {f['src_ip'],f['dst_ip']}=={unit['actor_ip'],unit['target_ip']}]
def case_score(unit,flows):
 selected=case_flows(unit,flows)
 return {'unit_id':unit['unit_id'],'observed_flows':len(selected),'score':max((x['score'] for x in selected),default=None),'flow_ids':[x['flow_id'] for x in selected]}
