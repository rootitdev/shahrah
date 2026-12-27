async function mobilePost(path,data={}){
 const response=await fetch('/settle/mobile/'+path,{method:'POST',cache:'no-store',
  headers:{'Content-Type':'application/json','X-Owner-Mobile':'1'},body:JSON.stringify(data)});
 const result=await response.json();
 if(!response.ok)throw Error(result.error||'درخواست ناموفق بود');
 return result;
}
async function mobileKey(register,password,username){
 const action=register?'register':'login';
 const options=await mobilePost(action+'/options',{password,username});
 const publicKey=register?PublicKeyCredential.parseCreationOptionsFromJSON(options):PublicKeyCredential.parseRequestOptionsFromJSON(options);
 let credential;
 try{credential=await navigator.credentials[register?'create':'get']({publicKey})}
 catch(error){
  if(register && error.name==='InvalidStateError'){
   localStorage.setItem('settle-key-ready','1');
   if(options.user?.name)localStorage.setItem('settle-key-name',options.user.name);
   throw Error('کلید ورود قبلاً ثبت شده است. در صفحه ورود، «ورود با قفل گوشی» را انتخاب کنید.');
  }
  throw error;
 }
 const verified=await mobilePost(action+'/verify',{password,username,credential:credential.toJSON()});
 if(register){localStorage.setItem('settle-key-ready','1');localStorage.setItem('settle-key-name',verified.username);}
 else location.replace('/settle/');
}