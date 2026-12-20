import {InputError} from './schedule.mjs';
export function securityMode(mode='home'){
 if(mode!=='home')throw Error('Only Patchplan Home Edition is supported');
 return mode;
}
export function security(db,config=process.env){
 const mode=securityMode(config.PATCHPLAN_SECURITY_MODE);
 db.exec(`CREATE TABLE IF NOT EXISTS security_audit (
 id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL,
 method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, subject TEXT NOT NULL DEFAULT '')`);
 const append=db.prepare('INSERT INTO security_audit(at,actor,role,method,path,status,subject) VALUES (?,?,?,?,?,?,?)');
 return {mode,
  authorize(principal){
   if(principal?.role!=='admin'||!principal.id)throw new InputError('Administrator session required',403);
  },
  record(principal,method,path,status,subject=''){append.run(Date.now(),principal.id,principal.role,method,path,status,subject)},
  history(){return db.prepare('SELECT * FROM security_audit ORDER BY id DESC LIMIT 200').all()}
 };
}
