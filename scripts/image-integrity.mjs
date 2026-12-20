import {createHash} from 'node:crypto';
import {readFileSync,readdirSync,lstatSync,writeFileSync} from 'node:fs';
import {join,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
export function hashTree(root){
 const hash=createHash('sha256');
 function walk(dir){
  for(const name of readdirSync(dir).sort()){
   const p=join(dir,name), rel=relative(root,p);
   if(rel==='.image-sha256')continue;
   const st=lstatSync(p);
   if(st.isDirectory()){walk(p);continue}
   if(st.isSymbolicLink()){
    if(!rel.startsWith('node_modules/.bin/'))throw Error('Unexpected image symlink '+rel);
   }else if(!st.isFile())throw Error('Unexpected image entry '+rel);
   hash.update(JSON.stringify([rel,createHash('sha256').update(readFileSync(p)).digest('hex')]));
  }
 }
 walk(root);return hash.digest('hex');
}
export function check(root){
 if(hashTree(root)!==readFileSync(join(root,'.image-sha256'),'utf8'))throw Error('Home image differs from the original build');
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
 if(process.argv[2]==='seal')writeFileSync('/app/.image-sha256',hashTree('/app'),{flag:'wx'});
 else {check('/app');await import('../server.mjs')}
}
