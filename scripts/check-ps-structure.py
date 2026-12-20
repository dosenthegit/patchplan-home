"""Structural smoke check for PowerShell files (3.3.0): balanced (), {} and [] outside strings,
here-strings and comments. Not a parser: it catches truncated or mis-patched files on hosts
without PowerShell. The Windows CI job runs PSScriptAnalyzer and the native tests."""
import sys
def check(path):
    s=open(path,encoding='utf-8').read()
    stack=[];i=0;line=1;n=len(s)
    pairs={')':'(','}':'{',']':'['}
    while i<n:
        c=s[i]
        if c=='\n': line+=1
        if c=='#' :
            while i<n and s[i]!='\n': i+=1
            continue
        if s.startswith('<#',i):
            j=s.index('#>',i); line+=s[i:j].count('\n'); i=j+2; continue
        if s.startswith("@'",i) and s[i+2]=='\n':
            j=s.index("\n'@",i); line+=s[i:j].count('\n'); i=j+3; continue
        if s.startswith('@"',i) and s[i+2]=='\n':
            j=s.index('\n"@',i); line+=s[i:j].count('\n'); i=j+3; continue
        if c=="'":
            j=i+1
            while True:
                k=s.index("'",j)
                if k+1<n and s[k+1]=="'": j=k+2; continue
                break
            line+=s[i:k].count('\n'); i=k+1; continue
        if c=='"':
            j=i+1
            while True:
                k=s.index('"',j)
                if s[k-1]=='`': j=k+1; continue
                if k+1<n and s[k+1]=='"': j=k+2; continue
                break
            line+=s[i:k].count('\n'); i=k+1; continue
        if c=='`': i+=2; continue
        if c in '({[': stack.append((c,line))
        elif c in ')}]':
            if not stack or stack[-1][0]!=pairs[c]:
                print(path,'mismatch',c,'at line',line,'open',stack[-1] if stack else None); return False
            stack.pop()
        i+=1
    if stack: print(path,'unclosed',stack[-3:]); return False
    return True
ok=all([check(p) for p in sys.argv[1:]])
print(('PASS: PowerShell structure of %d files' % len(sys.argv[1:])) if ok else 'FAIL')
sys.exit(0 if ok else 1)
