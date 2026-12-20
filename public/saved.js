import {isDemoMode} from './model.js';
export async function saved(parent,view,current,apply){
  try{
    if(!parent||parent.querySelector('[data-saved]'))return;
    const {userKey}=await (await fetch('/api/security')).json();
    if(!userKey)return;
    const key=JSON.stringify(['patchplan-filters',userKey,view,isDemoMode()]);
    const values=new Map(JSON.parse(localStorage.getItem(key)||'[]'));
    const select=document.createElement('select');
    select.dataset.saved=view;
    select.setAttribute('aria-label','Saved filters');
    select.onchange=()=>{if(values.has(select.value))apply(values.get(select.value));};
    function draw(){
      select.replaceChildren(new Option('Saved filters',''),...[...values.keys()].map(n=>new Option(n,n)));
    }
    function button(label,fn){
      const b=document.createElement('button');
      b.className='button';b.type='button';b.textContent=label;
      b.onclick=()=>{
        if(!fn())return;
        try{localStorage.setItem(key,JSON.stringify([...values]));draw();}catch{alert('Browser storage is unavailable.');}
      };
      return b;
    }
    draw();
    parent.append(select,button('Save filters',()=>{
      const name=prompt('Name this filter')?.trim().slice(0,80);
      if(name&&(!values.has(name)||confirm('Replace this filter?')))return values.set(name,{...current()});
    }),button('Delete filter',()=>values.delete(select.value)));
  }catch{ /* Storage may be disabled. Filtering remains available. */ }
}
