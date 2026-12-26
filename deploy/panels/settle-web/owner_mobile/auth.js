async function mobilePost(path,data={}){
 const response=await fetch('/settle/mobile/'+path,{method:'POST',cache:'no-store',
  headers:{'Content-Type':'application/json','X-Owner-Mobile':'1'},body:JSON.stringify(data)});
 const result=await response.json();
 if(!response.ok)throw Error(result.error||'درخواست ناموفق بود');
 return result;
}
async function ownerKey(register,password){
 const action=register?'register':'login';
 const options=await mobilePost(action+'/options',{password});
 const publicKey=register?PublicKeyCredential.parseCreationOptionsFromJSON(options):PublicKeyCredential.parseRequestOptionsFromJSON(options);
 let credential;
 try{credential=await navigator.credentials[register?'create':'get']({publicKey})}
 catch(error){
  if(register && error.name==='InvalidStateError'){
   localStorage.setItem('settle-key-ready','1');
   throw Error('کلید ورود قبلاً ثبت شده است. در صفحه ورود، «ورود با قفل گوشی» را انتخاب کنید.');
  }
  throw error;
 }
 await mobilePost(action+'/verify',{password,credential:credential.toJSON()});
 if(register)localStorage.setItem('settle-key-ready','1');
 else location.replace('/settle/');
}