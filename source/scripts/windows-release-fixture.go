// Test-only: creates a complete Windows release fixture with a fresh in-memory
// Ed25519 key. No private key is written, and no staged file is executable.
package main

import (
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "sort"
)

func check(err error) { if err != nil { panic(err) } }
func main() {
 if len(os.Args)!=3 { panic("expected release-contents path and temporary fixture directory") }
 raw,err:=os.ReadFile(os.Args[1]);check(err)
 var definition struct { PackageFiles map[string][]string `json:"packageFiles"` }
 check(json.Unmarshal(raw,&definition))
 names:=definition.PackageFiles["windows"];sort.Strings(names)
 if len(names)==0 { panic("missing Windows package file definition") }
 dir:=os.Args[2];stage:=filepath.Join(dir,"package");check(os.Mkdir(stage,0700))
 pub,priv,err:=ed25519.GenerateKey(rand.Reader);check(err)
 kid:=sha256.Sum256(pub)
 var files []map[string]any
 for _,name:=range names {
  data:=[]byte("synthetic release fixture: "+name)
  check(os.WriteFile(filepath.Join(stage,name),data,0600))
  hash:=sha256.Sum256(data)
  files=append(files,map[string]any{"name":name,"size":len(data),"sha256":hex.EncodeToString(hash[:])})
 }
 components:=map[string]any{"agent":"3.2.0","guard":"3.2.0","api":1}
 doc:=map[string]any{"schema":"patchplan-home-release-v2","product":"patchplan-home","edition":"home","platform":"windows","arch":"amd64","target":"windows-amd64","version":"3.2.1","components":components,"files":files,"keyId":hex.EncodeToString(kid[:8])}
 writeSigned:=func(base string){
  data,err:=json.Marshal(doc);check(err)
  check(os.WriteFile(filepath.Join(base,"release.json"),data,0600))
  sig:=base64.StdEncoding.EncodeToString(ed25519.Sign(priv,data))+"\n"
  check(os.WriteFile(filepath.Join(base,"release.sig"),[]byte(sig),0600))
 }
 writeSigned(stage)
 components["api"]=2
 bad:=filepath.Join(dir,"unsupported");check(os.Mkdir(bad,0700));writeSigned(bad)
 fmt.Println(base64.StdEncoding.EncodeToString(pub))
}
