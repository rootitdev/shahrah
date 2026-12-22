'use strict';
const $=id=>document.getElementById(id), fa=n=>n.toLocaleString('fa-IR');
const statuses={active:'فعال',limited:'اتمام حجم',expired:'منقضی',disabled:'غیرفعال',on_hold:'در انتظار',unknown:'نامشخص'};
let users=[], page=1, busy=false;
function show(yes){
  $('login').hidden=yes;
  $('panel').hidden=$('logout').hidden=!yes;
  if(!yes){users=[];$('rows').replaceChildren();$('password').value='';}
}
function message(text,error=false){
  $('message').textContent=text;
  $('message').classList.toggle('error',error);
}
async function api(path,data){
  const res=await fetch('/ai/'+path,{method:data?'POST':'GET',headers:{'Content-Type':'application/json','X-Shahrah-AI':'1'},body:data?JSON.stringify(data):undefined,cache:'no-store'});
  if(res.status===401)show(false);
  const obj=await res.json();
  if(!res.ok)throw new Error(obj.error||'برای ادامه وارد شوید.');
  return obj;
}
function el(tag,text,cls=''){
  const e=document.createElement(tag);
  e.className=cls;e.textContent=text;return e;
}
function draw(){
  const q=$('query').value.trim().toLowerCase().replace(/[۰-۹]/g,c=>'۰۱۲۳۴۵۶۷۸۹'.indexOf(c)).replace(/^#/,'');
  const filter=$('filter').value;
  const filtered=users.filter(u=>(!q||u.name.toLowerCase().includes(q)||u.id===q)&&
    (filter==='all'||filter==='allowed'&&u.allowed||filter==='eligible'&&u.eligible&&!u.allowed||filter==='pending'&&u.allowed&&!u.active));
  const last=Math.max(1,Math.ceil(filtered.length/10));
  page=Math.max(1,Math.min(last,page));
  $('total').textContent=fa(users.length);
  $('active').textContent=fa(users.filter(u=>u.active).length);
  $('pending').textContent=fa(users.filter(u=>u.allowed&&!u.active).length);
  $('rows').replaceChildren();
  for(const u of filtered.slice((page-1)*10,page*10)){
    const row=el('div','','row'), info=el('div','');
    info.append(el('b',u.name),el('small','شناسه '+u.id+' · حساب '+(statuses[u.status]||u.status)));
    const action=u.allowed?'لغو دسترسی':'فعال‌سازی';
    const btn=el('button',u.allowed||u.eligible?action:'غیرقابل فعال‌سازی',u.allowed?'remove':'primary');
    btn.disabled=busy||(!u.allowed&&!u.eligible);
    btn.onclick=()=>{
      if(!busy&&confirm(action+' برای '+u.name+' (شناسه '+u.id+')؟')){
        refresh({action:u.allowed?'remove':'add',id:u.id},action+' برای '+u.name+' انجام شد.');
      }
    };
    row.append(info,el('span',u.active?'● فعال':u.allowed?'در انتظار':'بدون دسترسی',u.active?'ok':u.allowed?'wait':''),btn);
    $('rows').append(row);
  }
  if(!filtered.length)$('rows').append(el('p','کاربری پیدا نشد.'));
  $('page').textContent=fa(page)+' از '+fa(last)+' · '+fa(filtered.length)+' کاربر';
  $('prev').disabled=page===1;$('next').disabled=page===last;
}
async function refresh(change,success=''){
  if(busy)return;
  busy=true;draw();message(change?'در حال ثبت تغییر…':'در حال دریافت فهرست…');
  try{
    const obj=await api('users',change);
    users=obj.users.sort((a,b)=>Number(b.allowed)-Number(a.allowed));
    show(true);message(success);
  }catch(e){
    if($('login').hidden)show(true);
    users=[];message(e.message,true);
  }finally{busy=false;draw();}
}
$('login').onsubmit=async e=>{
  e.preventDefault();
  const btn=$('login').querySelector('button');btn.disabled=true;
  try{
    await api('login',{user:$('user').value,password:$('password').value});
    $('password').value='';show(true);await refresh();
  }catch(err){message(err.message,true);}finally{btn.disabled=false;}
};
$('logout').onclick=async()=>{
  if(busy)return;
  try{await api('logout',{});show(false);message('');}catch(e){message(e.message,true);}
};
$('query').oninput=$('filter').onchange=()=>{page=1;draw();};
$('prev').onclick=()=>{page--;draw();};
$('next').onclick=()=>{page++;draw();};
$('refresh').onclick=()=>refresh();
refresh();
