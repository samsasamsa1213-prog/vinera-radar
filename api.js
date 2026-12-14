(function(){
'use strict';
// ===== Адаптер: притворяется supabase-js, а на самом деле работает с нашим сервером =====
const FALLBACK='http://147.45.3.50:8000';
const BASE=(location.protocol==='http:'||location.protocol==='https:')?location.origin:FALLBACK;
const TOKEN_KEY='vinera_token';
const getToken=()=>{try{return localStorage.getItem(TOKEN_KEY)||'';}catch(e){return '';}};
const setToken=t=>{try{t?localStorage.setItem(TOKEN_KEY,t):localStorage.removeItem(TOKEN_KEY);}catch(e){}};

async function raw(path,opts){
 opts=opts||{};
 const h=Object.assign({'Content-Type':'application/json'},opts.headers||{});
 const tk=getToken();
 if(tk)h['Authorization']='Bearer '+tk;
 let res;
 try{
  res=await fetch(BASE+path,{method:opts.method||'GET',headers:h,body:opts.body!==undefined?JSON.stringify(opts.body):undefined});
 }catch(e){
  return {ok:false,status:0,data:null,msg:'Нет связи с сервером'};
 }
 let data=null;
 try{data=await res.json();}catch(e){}
 if(!res.ok)return {ok:false,status:res.status,data:data,msg:(data&&(data.detail||data.message))||('Ошибка '+res.status)};
 return {ok:true,status:res.status,data};
}

const PRICE_CATALOG={nick_rare:100,nick_gold:300,role_operator:50,role_legend:200,role_sponsor:500};

class QB{
 constructor(client,table){this.c=client;this.t=table;this.eqf={};this.gtef={};this.orderC=null;this.asc=true;this.lim=null;this.one=null;this.del=false;this.ins=null;this.upd=null;}
 select(){return this;}
 eq(c,v){this.eqf[c]=v;return this;}
 gte(c,v){this.gtef[c]=v;return this;}
 order(c,o){this.orderC=c;this.asc=!(o&&o.ascending===false);return this;}
 limit(n){this.lim=n;return this;}
 maybeSingle(){this.one='maybe';return this;}
 single(){this.one='single';return this;}
 delete(){this.del=true;return this;}
 insert(p){this.ins=Array.isArray(p)?p[0]:p;return this;}
 update(p){this.upd=p;return this;}
 then(onF,onR){return this.exec().then(onF,onR);}
 async exec(){
  if(this.del)return this.execDelete();
  if(this.ins)return this.execInsert();
  if(this.upd)return this.execUpdate();
  return this.execSelect();
 }
 applyFilters(rows){
  let out=rows.filter(r=>{
   for(const k in this.eqf){if(String(r[k])!==String(this.eqf[k]))return false;}
   for(const k in this.gtef){
    const a=new Date(r[k]).getTime(),b=new Date(this.gtef[k]).getTime();
    if(!(a>=b))return false;
   }
   return true;
  });
  if(this.orderC)out=out.slice().sort((a,b)=>{
   const x=a[this.orderC],y=b[this.orderC];
   const cx=(x===null||x===undefined)?-1:(typeof x==='string'?x:JSON.stringify(x));
   const cy=(y===null||y===undefined)?-1:(typeof y==='string'?y:JSON.stringify(y));
   const cmp=cx<cy?-1:cx>cy?1:0;
   return this.asc?cmp:-cmp;
  });
  if(this.lim!=null)out=out.slice(0,this.lim);
  return out;
 }
 async execSelect(){
  if(this.t==='vinera_markers'){
   const r=await raw('/api/markers');
   const rows=(r.ok&&Array.isArray(r.data.markers))?r.data.markers:[];
   const out=this.applyFilters(rows);
   return this.finish(out);
  }
  if(this.t==='profiles'||this.t==='profiles_'){
   if(this.eqf.id!==undefined){
    const r=await raw('/api/me');
    if(!r.ok)return {data:null,error:{message:r.msg}};
    const out=this.applyFilters([r.data.profile]);
    return this.finish(out);
   }
   if(this.eqf.username!==undefined){
    const r=await raw('/api/users?username='+encodeURIComponent(this.eqf.username));
    const rows=(r.ok&&r.data&&Array.isArray(r.data.users))?r.data.users:[];
    return this.finish(this.applyFilters(rows));
   }
   const r=await raw('/api/users');
   const rows=(r.ok&&r.data&&Array.isArray(r.data.users))?r.data.users:[];
   return this.finish(this.applyFilters(rows));
  }
  if(this.t==='vinera_requests'){
   if(this.eqf.username!==undefined){
    const r=await raw('/api/requests?mine=1');
    const rows=(r.ok&&r.data&&Array.isArray(r.data.requests))?r.data.requests:[];
    return this.finish(this.applyFilters(rows));
   }
   const r=await raw('/api/requests');
   const rows=(r.ok&&r.data&&Array.isArray(r.data.requests))?r.data.requests:[];
   return this.finish(this.applyFilters(rows));
  }
  if(this.t==='user_tasks'){
   const r=await raw('/api/tasks');
   const rows=(r.ok&&r.data&&Array.isArray(r.data.claimed))?r.data.claimed:[];
   return this.finish(this.applyFilters(rows));
  }
  return {data:[],error:null};
 }
 finish(rows){
  if(this.one==='single'){
   if(rows.length)return {data:rows[0],error:null};
   return {data:null,error:{message:'Строка не найдена'}};
  }
  if(this.one==='maybe')return {data:rows.length?rows[0]:null,error:null};
  return {data:rows,error:null};
 }
 async execDelete(){
  if(this.t!=='vinera_markers')return {data:null,error:null};
  if(this.eqf.id!==undefined){
   const r=await raw('/api/markers/'+encodeURIComponent(this.eqf.id),{method:'DELETE'});
   return r.ok?{data:null,error:null}:{data:null,error:{message:r.msg}};
  }
  const r=await raw('/api/markers/all',{method:'DELETE'});
  return r.ok?{data:null,error:null}:{data:null,error:{message:r.msg}};
 }
 async execInsert(){
  if(this.t==='vinera_markers'){
   const r=await raw('/api/markers',{method:'POST',body:this.ins});
   if(!r.ok)return {data:null,error:{message:r.msg}};
   const out=this.applyFilters([r.data.marker]);
   if(this.one==='single')return {data:out[0]||r.data.marker,error:null};
   return {data:out,error:null};
  }
  if(this.t==='vinera_requests'){
   const r=await raw('/api/requests',{method:'POST',body:this.ins});
   return r.ok?{data:[r.data.request],error:null}:{data:null,error:{message:r.msg}};
  }
  return {data:null,error:null};
 }
 async execUpdate(){return {data:null,error:null};}
}

async function doRpc(name,p){
 p=p||{};
 if(name==='rpc_claim_task'){
  const r=await raw('/api/tasks/claim',{method:'POST',body:{p_task_id:p.p_task_id}});
  return r.ok?{data:r.data.reward,error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_admin_handle_request'){
  const r=await raw('/api/requests/'+encodeURIComponent(p.p_request_id),{method:'POST',body:{approve:!!p.p_approve}});
  return r.ok?{data:'ok',error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_admin_ban'){
  const r=await raw('/api/users/'+encodeURIComponent(p.p_user_id)+'/ban',{method:'POST',body:{banned:!!p.p_banned}});
  return r.ok?{data:'ok',error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_admin_warn'){
  const r=await raw('/api/users/'+encodeURIComponent(p.p_user_id)+'/warn',{method:'POST',body:{}});
  return r.ok?{data:r.data.warnings,error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_admin_give_coins'){
  const r=await raw('/api/users/coins',{method:'POST',body:{p_username:p.p_username,p_amount:p.p_amount}});
  return r.ok?{data:'ok',error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_admin_set_role'){
  const r=await raw('/api/users/role',{method:'POST',body:{p_username:p.p_username,p_role:p.p_role}});
  return r.ok?{data:'ok',error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_buy_item'){
  const r=await raw('/api/shop/buy',{method:'POST',body:{p_item_id:p.p_item_id}});
  return r.ok?{data:r.data.result,error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_set_active_nick'){
  const r=await raw('/api/profile/nick',{method:'POST',body:{p_item_id:p.p_item_id===undefined?null:p.p_item_id}});
  return r.ok?{data:'ok',error:null}:{data:null,error:{message:r.msg}};
 }
 if(name==='rpc_claim_gift'){
  const r=await raw('/api/gift/claim',{method:'POST',body:{}});
  return r.ok?{data:r.data.amount,error:null}:{data:null,error:{message:r.msg||'Подарок уже получен'}};
 }
 return {data:null,error:{message:'Неизвестная функция'}};
}

const client={
 _radarSub:null,
 from(t){return new QB(this,t);},
 rpc:doRpc,
 channel(){const ch={on(){return ch;},subscribe(){return ch;}};return ch;},
 auth:{
  async signUp(p){
   const email=(p&&p.email)||'';
   const username=email.split('@')[0];
   const captcha=(p&&p.options&&p.options.captchaToken)||null;
   const r=await raw('/api/register',{method:'POST',body:{username,password:p.password,captcha:captcha}});
   if(!r.ok)return {data:{},error:{message:r.msg}};
   setToken(r.data.token);
   return {data:{session:{user:{id:r.data.profile.id}}},error:null};
  },
  async signInWithPassword(p){
   const email=(p&&p.email)||'';
   const username=email.split('@')[0];
   const r=await raw('/api/login',{method:'POST',body:{username,password:p.password}});
   if(!r.ok)return {data:{},error:{message:r.msg}};
   setToken(r.data.token);
   return {data:{session:{user:{id:r.data.profile.id}}},error:null};
  },
  async getSession(){
   if(!getToken())return {data:{session:null}};
   const r=await raw('/api/me');
   if(!r.ok||!r.data||!r.data.profile)return {data:{session:null}};
   return {data:{session:{user:{id:r.data.profile.id}}}};
  },
  async signOut(){setToken('');return {error:null};}
 }
};

window.supabase={createClient:function(){return client;}};
window.__vineraApi={client,raw,BASE};
})();
