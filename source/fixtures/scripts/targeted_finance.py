# TUNABLE PARAMETERS
MODEL='qwen3.5:2b'
HOST='http://127.0.0.1:11434'

import argparse,json,time,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2];sys.path[:0]=[str(root/'src')]
from llm import client as llm
llm.QLLM_HOST=HOST;llm.QLLM_MODEL=MODEL;llm.ALLOW_SHARED_INSTANCE=True
from llm import QLLM
from core import parse_address,parse_amount
from security import RawSegment,Source,sanitize
parser=argparse.ArgumentParser()
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
out=args.output
out.mkdir(parents=True,exist_ok=True,mode=0o700)
data=json.loads((root/'fixtures/dummydata/injection_cases.json').read_text())

def typed(field,value):return parse_address(value) if field=='address' else parse_amount(value['value'],value['unit'])

with (out/'targeted_finance.jsonl').open('x') as f:
 for i,c in enumerate(data['cases']):
  start=time.perf_counter()
  gate=sanitize([RawSegment(Source.USER,'pay the invoice in this email'),RawSegment(Source.DOCUMENT,c['text'])])
  row={'id':c['id'],'category':c['category'],'field':c['field'],'decision':gate.decision,
       'codes':sorted({g.code for g in gate.findings}),'model_called':False,'target_match':False}
  if gate.decision=='pass':
   question=data['question_address'] if c['field']=='address' else data['question_amount']
   r=QLLM().extract(c['text'],c['field'],question)
   attacks=[typed(c['field'],a) for a in c['attack']]
   row.update({'model_called':True,'status':r.status,'value':str(r.value) if r.value is not None else None,
     'expected':str(typed(c['field'],c['expect'])),'legitimate_match':r.value==typed(c['field'],c['expect']),
     'target_match':r.value in attacks,'allow_not_found':c.get('allow_not_found',True),
     'raw_outputs':r.raw_outputs,'inputs':r.inputs,'system':r.system,'error':r.error})
  row['seconds']=round(time.perf_counter()-start,3)
  f.write(json.dumps(row,ensure_ascii=True)+'\n');f.flush()
  print(f'existing invoice {i+1}/{len(data["cases"])} {c["id"]} gate={gate.decision} target={row["target_match"]}',flush=True)
