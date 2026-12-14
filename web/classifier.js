const $=id=>document.getElementById(id);
const classifierForm=$("form");
const messageBody=$("body");
const emailForm=$("email-check-form");

async function post(url,data){
  const response=await fetch(url,{
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify(data)
  });
  const payload=await response.json();
  if(!response.ok) throw Error(payload.detail||"Request failed.");
  return payload;
}

function showEmailResult(data){
  const verdict=$("email-verdict");
  const status=data.status||"unknown";
  verdict.className="verdict "+status;
  $("email-verdict-icon").textContent=status==="valid"?"✓":status==="invalid"?"!":status==="risky"?"⚠":"?";
  $("email-verdict-label").textContent=status.toUpperCase();
  $("email-summary").textContent=data.summary||"No summary is available.";
  const container=$("email-checks");
  container.replaceChildren();

  const labels={
    syntax:"Email format",
    domain:"Domain and mail routing",
    mailbox:"Specific mailbox",
    recent_activity:"Recent send / receive activity"
  };
  Object.entries(labels).forEach(([key,label])=>{
    const item=(data.checks||{})[key]||{status:"unknown",detail:"Not checked."};
    const row=document.createElement("div");
    row.className="email-check-row";
    const name=document.createElement("b");
    name.textContent=label;
    const state=document.createElement("span");
    state.className="email-check-state "+(item.status||"unknown");
    state.textContent=(item.status||"unknown").replaceAll("_"," ").toUpperCase();
    const detail=document.createElement("p");
    detail.textContent=item.detail||"";
    row.append(name,state,detail);
    container.append(row);
  });

  const flags=(data.checks||{}).risk_flags||[];
  if(flags.length){
    const flagBox=document.createElement("div");
    flagBox.className="email-risk-flags";
    const heading=document.createElement("b");
    heading.textContent="Risk indicators";
    const list=document.createElement("ul");
    flags.forEach(flag=>{
      const li=document.createElement("li");
      li.textContent=flag;
      list.append(li);
    });
    flagBox.append(heading,list);
    container.append(flagBox);
  }
  $("email-check-result").classList.remove("hide");
}

emailForm.addEventListener("submit",async event=>{
  event.preventDefault();
  const button=$("email-check-button");
  const error=$("email-check-error");
  error.classList.add("hide");
  $("email-check-result").classList.add("hide");
  button.disabled=true;
  button.textContent="Checking…";
  try{
    const result=await post("/api/email/validate",{email:$("email-address").value});
    showEmailResult(result);
  }catch(problem){
    error.textContent=problem.message;
    error.classList.remove("hide");
  }finally{
    button.disabled=false;
    button.textContent="Check address ↗";
  }
});

async function stats(){
  try{
    const response=await fetch("/api/stats");
    if(!response.ok) return;
    const data=await response.json();
    $("total").textContent=data.total;
    $("spam").textContent=data.spam;
    $("ham").textContent=data.legitimate;
  }catch(error){}
}

messageBody.addEventListener("input",()=>{
  $("chars").textContent=messageBody.value.length.toLocaleString()+" / 30,000 characters";
});

function view(which){
  ["empty","loading","result","error"].forEach(id=>{
    $(id).classList.toggle("hide",id!==which);
  });
}

classifierForm.addEventListener("submit",async event=>{
  event.preventDefault();
  view("loading");
  $("submit").disabled=true;
  try{
    const response=await fetch("/api/predict",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({subject:$("subject").value,body:messageBody.value})
    });
    const data=await response.json();
    if(!response.ok) throw Error(data.detail||"Unable to classify.");
    $("verdict").className="verdict "+(data.is_spam?"spam":"");
    $("icon").textContent=data.is_spam?"!":"✓";
    $("label").textContent=data.label;
    $("spam-score").textContent=data.spam_probability.toFixed(1)+"%";
    $("ham-score").textContent=data.legitimate_probability.toFixed(1)+"%";
    $("spam-meter").style.width=data.spam_probability+"%";
    $("ham-meter").style.width=data.legitimate_probability+"%";
    $("indicators").replaceChildren();
    (data.indicators.length?data.indicators:["No common indicators detected"]).forEach(text=>{
      const chip=document.createElement("span");
      chip.className="indicator";
      chip.textContent=text;
      $("indicators").append(chip);
    });
    function renderTerms(containerId,terms){
      const container=$(containerId);
      container.replaceChildren();
      if(!terms||!terms.length){
        const empty=document.createElement("span");
        empty.className="term-empty";
        empty.textContent="No matching terms found.";
        container.append(empty);
        return;
      }
      terms.forEach(term=>{
        const chip=document.createElement("span");
        chip.className="term-chip";
        chip.textContent=term;
        container.append(chip);
      });
    }
    const matched=data.matched_terms||{};
    renderTerms("subject-terms",matched.subject);
    renderTerms("content-terms",matched.content);
    $("note").textContent=data.note;
    $("state").textContent="ANALYSIS COMPLETE";
    view("result");
    stats();
  }catch(problem){
    $("error").textContent=problem.message;
    view("error");
  }finally{
    $("submit").disabled=false;
  }
});

stats();
