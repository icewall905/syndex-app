import json,glob,sys
def out(r,name):
    try: return r[name][0]['data']['main'][0][0]['json']
    except Exception: return None
calls=[]
for f in sorted(glob.glob(sys.argv[1]+'/[0-9]*.json')):
    d=json.load(open(f)); rd=d['data']['resultData']; r=rd['runData']; ex=d['id']
    b=(out(r,'Webhook') or {}).get('body') or {}
    mon=b.get('monitor') or {}; hb=b.get('heartbeat') or {}
    target=mon.get('url') if mon.get('url') not in (None,'','https://') else ':'.join(str(x) for x in [mon.get('hostname'),mon.get('port')] if x)
    calls.append((ex,{'kind':'received','at':d['startedAt'],'monitor':mon.get('name'),'monitor_type':mon.get('type'),
        'target':target or None,'alert_status':hb.get('status'),'alert_msg':hb.get('msg') or b.get('msg')}))
    svc=(out(r,'Service Config') or {}).get('serviceName') or mon.get('name') or '?'
    end=d.get('stoppedAt') or d['startedAt']; last=rd.get('lastNodeExecuted'); err=(rd.get('error') or {}).get('message')
    def note(kind,src,**kw):
        j=out(r,src) or {}; n=j.get('notification') or {}
        p={'kind':kind,'at':end,'title':n.get('title'),'message':n.get('message'),'priority':n.get('priority')}; p.update(kw); calls.append((ex,p))
    if 'Parse Agent Output' in r:
        j=out(r,'Parse Agent Output')
        acts=j.get('actions') if isinstance(j.get('actions'),list) else None
        note('agent_report','Parse Agent Output',agent_status=j.get('status'),verified=j.get('verified'),
             root_cause=j.get('root_cause') if isinstance(j.get('root_cause'),str) else None,
             actions=[a if isinstance(a,str) else json.dumps(a) for a in acts] if acts else None,
             next_steps=j.get('next_steps') if isinstance(j.get('next_steps'),str) else None,
             kb_note=j.get('kb_note') if isinstance(j.get('kb_note'),str) else None)
    elif d['status']=='error':
        calls.append((ex,{'kind':'agent_error','at':end,'priority':8,'error':err,
            'title':f'[{svc}] Agent crashed in {last} - no report, no Gotify',
            'message':f'The run stopped with an error in node "{last}": {err}\nNo notification was sent and the agent lease was not released.'}))
    elif 'Explain Not Admitted' in r: note('not_investigated','Explain Not Admitted')
    elif 'Describe Blip' in r: note('blip','Describe Blip')
    elif 'Gotify Reboot All Clear' in r:
        g=out(r,'Gotify Reboot All Clear') or {}
        calls.append((ex,{'kind':'reboot_all_clear','at':end,'title':g.get('title'),'message':g.get('message'),'priority':g.get('priority',3)}))
    elif last=='First For This Boot?':
        c=out(r,'Classify Reboot Wait') or {}
        calls.append((ex,{'kind':'reboot_dup','at':end,'priority':1,'title':f'[{svc}] host {c.get("hostname","?")} rebooted - already reported for this boot','message':'Silent: the all-clear for this boot was already sent.'}))
    elif 'Classify External' in r and 'Gotify External Outage' in r: note('external_outage','Classify External')
    elif 'Describe Back Up' in r: note('external_back_up','Describe Back Up')
    elif last=='Agent Slot Available?':
        calls.append((ex,{'kind':'not_investigated','at':end,'priority':3,'title':f'[{svc}] down - not investigated (cooldown or agents busy)','message':'Silent: older workflow version sent no notification when the agent slot was taken.'}))
    elif last=='Still Down?':
        calls.append((ex,{'kind':'blip','at':end,'priority':2,'title':f'[{svc}] short outage - up again before investigation','message':'Silent: older workflow version sent no notification for blips.'}))
with open(sys.argv[2],"w",encoding="utf-8") as o:
    for ex,p in calls:
        s=json.dumps({k:v for k,v in p.items() if v is not None},ensure_ascii=False)
        assert '$kq$' not in s
        o.write(f"SELECT kuma_log('{int(ex)}', $kq${s}$kq$::jsonb);\n")
print(len(calls))
