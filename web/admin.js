const $=id=>document.getElementById(id);
async function api(url,options={}){
  const response=await fetch(url,{
    ...options,
    headers:{"Content-Type":"application/json",...(options.headers||{})}
  });
  const data=await response.json();
  if(!response.ok) throw Error(data.detail||"Request failed.");
  return data;
}
function showError(message){
  $("login-message").textContent=message;
  $("login-message").classList.remove("hide");
}
function showDashboardError(message){
  $("dashboard-message").textContent=message;
  $("dashboard-message").classList.remove("hide");
}
function showDashboard(){
  $("login-panel").classList.add("hide");
  $("dashboard").classList.remove("hide");
}
function showLogin(){
  $("dashboard").classList.add("hide");
  $("login-panel").classList.remove("hide");
}
$("login-form").addEventListener("submit",async event=>{
  event.preventDefault();
  const button=$("login-button");
  button.disabled=true;
  $("login-message").classList.add("hide");
  try{
    await api("/api/admin/login",{
      method:"POST",
      body:JSON.stringify({password:$("password").value})
    });
    $("password").value="";
    showDashboard();
  }catch(error){
    showError(error.message);
  }finally{
    button.disabled=false;
  }
});
$("logout").addEventListener("click",async()=>{
  const button=$("logout");
  button.disabled=true;
  try{
    await api("/api/admin/logout",{method:"POST",body:"{}"});
    showLogin();
  }catch(error){
    showDashboardError("Unable to sign out: "+error.message);
  }finally{
    button.disabled=false;
  }
});
api("/api/admin/status").then(status=>{
  if(status.authenticated) showDashboard();
}).catch(()=>{});
