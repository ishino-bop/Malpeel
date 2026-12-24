"""Times every search pattern in the code on long, awkward text. One that takes far too long is a way to stall the scanner.
usage: python tests/pattern_check.py      (not collected by pytest, takes about two minutes)"""
import ast,sys,re,time,signal,pathlib,importlib; R=str(pathlib.Path(__file__).resolve().parent.parent)+'/'; sys.path.insert(0,R)
from re import _parser as P, _constants as C
pats={}
class T(BaseException): pass
def st(*a): raise T
signal.signal(signal.SIGALRM,st)
# static literals and compiled module objects
orig=re.compile; seen=set()
def lits(node,b):
    if isinstance(node,ast.Constant) and isinstance(node.value,(str,bytes)): return node.value
for f in sorted(pathlib.Path(R).glob('*.py')):
    M=importlib.import_module(f.stem) if f.stem not in('make',) else None
    for n in ast.walk(ast.parse(f.read_text())):
        if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in('search','match','fullmatch','finditer','findall','sub','split','compile','subn') and isinstance(n.func.value,ast.Name) and n.func.value.id=='re' and n.args:
            fl=0
            for x in list(n.args[1:])+[k.value for k in n.keywords]:
                try: v=eval(compile(ast.Expression(x),'','eval'),{'re':re}); fl|=int(v) if isinstance(v,re.RegexFlag) else 0
                except Exception: pass
            try: v=eval(compile(ast.Expression(n.args[0]),'','eval'),dict(vars(M)))
            except Exception: pats.setdefault(('?',ast.unparse(n.args[0])[:80],0),f'{f.name}:{n.lineno}'); continue
            if isinstance(v,re.Pattern): v,fl=v.pattern,v.flags
            if isinstance(v,(str,bytes)): pats.setdefault((v,fl&~int(re.U) if isinstance(v,bytes) else fl,n.func.attr if n.func.attr in('match','fullmatch') else 'search'),f'{f.name}:{n.lineno}')
    for k,v in vars(M).items():
        def go(v,d=0):
            if isinstance(v,re.Pattern): pats.setdefault((v.pattern,v.flags&~int(re.U) if isinstance(v.pattern,bytes) else v.flags,'search'),f'{f.name}:{k}')
            elif isinstance(v,(list,tuple)) and d<4: [go(x,d+1) for x in v[:400]]
            elif isinstance(v,dict) and d<4 and len(v)<500: [go(x,d+1) for x in v.values()]
        if not k.startswith('__'): go(v)
def pieces(p,fl):
    """strings that each part of the pattern likes"""
    out=[]
    def one(seq,r=1):
        s=''
        for op,a in seq:
            if op is C.LITERAL: s+=chr(a)
            elif op is C.NOT_LITERAL: s+='a' if a!=97 else 'b'
            elif op is C.ANY: s+='a'
            elif op is C.IN:
                c=None
                if a and a[0][0] is C.NEGATE:
                    for t in 'a 0/x':
                        try:
                            if re.fullmatch(re.escape(t),t): c=t; break
                        except Exception: pass
                    c=c or 'a'
                else:
                    for o,v in a:
                        if o is C.LITERAL: c=chr(v)
                        elif o is C.RANGE: c=chr(v[0])
                        elif o is C.CATEGORY: c={C.CATEGORY_DIGIT:'1',C.CATEGORY_SPACE:' ',C.CATEGORY_WORD:'a',C.CATEGORY_NOT_SPACE:'a',C.CATEGORY_NOT_DIGIT:'a',C.CATEGORY_NOT_WORD:' '}.get(v,'a')
                        if c: break
                s+=c or 'a'
            elif op in(C.MAX_REPEAT,C.MIN_REPEAT) or op is getattr(C,'POSSESSIVE_REPEAT',None):
                x=one(a[2]); out.append(x); s+=x*max(a[0],1 if a[1] else 0)
            elif op is C.SUBPATTERN: s+=one(a[-1])
            elif op is C.BRANCH:
                xs=[one(q) for q in a[1]]; out.extend(xs[:40]); s+=xs[0]
        return s
    w=one(P.parse(p,fl)); return w,[x for x in dict.fromkeys(out) if x]
bad=[]; unk=[k for k in pats if k[0]=='?']
for (p,fl,how),where in pats.items():
    if p=='?': continue
    try: rx=re.compile(p,fl); w,ps=pieces(p,fl)
    except Exception as e: print('skip',where,repr(e)[:80]); continue
    b=isinstance(p,bytes); enc=(lambda s:s.encode('latin-1','replace')) if b else (lambda s:s)
    tries={x*1 for x in ps}|{w,w[:max(1,len(w)//2)],w[:-1] or 'a',' ','\n','a','(','<','"'}|{w[:k]+x for x in ps[:6] for k in (len(w)//2,)}
    tries|={'@'+x for x in ps[:12]}                    # lead + long run handled below
    worst=(0,'')
    for t in list(tries)[:60]:
        if not t: continue
        for lead in ('',w[:max(1,len(w)*2//3)][:60]):
            s=enc(lead+t*(60_000//len(t)+1)+'\x01!')
            signal.setitimer(signal.ITIMER_REAL,1.5); q=time.time()
            try:
                if how=='search':
                    for i,_ in enumerate(rx.finditer(s)):
                        if i>100000: break
                else: getattr(rx,how)(s)
            except T: pass
            except Exception: pass
            signal.setitimer(signal.ITIMER_REAL,0); q=time.time()-q
            if q>worst[0]: worst=(q,(lead[:20],t[:30]))
        if worst[0]>1.4: break
    if worst[0]>.35: bad.append((round(worst[0],2),where,(p if isinstance(p,str) else p.decode('latin-1'))[:130],worst[1]))
FINE = {"insight.py": "cut to 300 letters first", "deep.py": "cut to 600 letters first", "readcode.py": "reads only our own engine's answer"}
bad = [x for x in bad if x[0] > 1 and x[1].split(':')[0] not in FINE]
print(len(pats),'patterns timed,',len(bad),'can stall the scanner')
for x in sorted(bad,reverse=True): print(*x)
sys.exit(bool(bad))
