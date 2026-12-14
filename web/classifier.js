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
    domain:"Domain and mail routing"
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

function renderHighlightedText(container, source, matches, location){
  container.replaceChildren();
  const relevant=matches.filter(item=>
    item.term && (item.locations||[]).includes(location)
  );
  const uniqueTerms=new Map();
  relevant.forEach(item=>{
    const key=item.term.toLocaleLowerCase();
    if(!uniqueTerms.has(key)) uniqueTerms.set(key,item);
  });
  const terms=[...uniqueTerms.values()].sort((a,b)=>b.term.length-a.term.length);
  if(!terms.length){
    container.textContent=source||"No text provided.";
    return;
  }
  const escaped=terms.map(item=>item.term.split("").map(character=>"\\^$.*+?()[]{}|".includes(character)?"\\"+character:character).join(""));
  const pattern=new RegExp("("+escaped.join("|")+")","giu");
  let cursor=0;
  for(const found of source.matchAll(pattern)){
    const start=found.index;
    if(start>cursor) container.append(document.createTextNode(source.slice(cursor,start)));
    const term=found[0].toLocaleLowerCase();
    const item=uniqueTerms.get(term);
    const mark=document.createElement("mark");
    mark.className="email-highlight "+(item?.category||"");
    mark.textContent=found[0];
    container.append(mark);
    cursor=start+found[0].length;
  }
  if(cursor<source.length) container.append(document.createTextNode(source.slice(cursor)));
}

function view(which){
  ["empty","loading","result","error"].forEach(id=>{
    $(id).classList.toggle("hide",id!==which);
  });
}

$("reset-form").addEventListener("click",()=>{
  classifierForm.reset();
  $("chars").textContent="0 / 30,000 characters";
  $("state").textContent="AWAITING INPUT";
  $("spam-word-count").textContent="0 FOUND";
  const groups=$("spam-word-groups");
  groups.replaceChildren();
  const emptyGroup=document.createElement("p");
  emptyGroup.className="sidebar-empty";
  emptyGroup.textContent="Detected terms will appear here after you analyze an email.";
  groups.append(emptyGroup);
  $("highlighted-subject").textContent="No subject provided.";
  $("highlighted-content").textContent="";
  $("indicators").replaceChildren();
  $("note").textContent="";
  view("empty");
  $("subject").focus();
});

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
    const risk=data.risk_analysis||{score:0,level:"low",signals:[]};
    const riskPanel=$("risk-panel");
    riskPanel.className="risk-panel "+risk.level;
    $("risk-level").textContent=(risk.level||"low").toUpperCase()+" RISK";
    $("risk-score").textContent=(risk.score||0)+"/100";
    $("risk-meter-fill").style.width=(risk.score||0)+"%";
    const riskSignals=$("risk-signals");
    riskSignals.replaceChildren();
    (risk.signals&&risk.signals.length?risk.signals:["No additional risk patterns detected."]).forEach(signal=>{
      const item=document.createElement("li");
      item.textContent=signal;
      riskSignals.append(item);
    });
    $("indicators").replaceChildren();
    (data.indicators.length?data.indicators:["No common indicators detected"]).forEach(text=>{
      const chip=document.createElement("span");
      chip.className="indicator";
      chip.textContent=text;
      $("indicators").append(chip);
    });
    const groups=$("spam-word-groups");
    groups.replaceChildren();
    const matches=data.spam_word_matches||[];
    renderHighlightedText($("highlighted-subject"),$("subject").value||"No subject provided.",matches,"subject");
    renderHighlightedText($("highlighted-content"),messageBody.value,matches,"content");
    $("spam-word-count").textContent=matches.length+" FOUND";
    const categoryNames={
      urgency_and_threats:"Urgency and threats",
      money_prizes_and_gifts:"Money, prizes and gifts",
      banking_payments_and_investments:"Banking, payments and investments",
      account_identity_and_credentials:"Accounts, identity and credentials",
      links_downloads_and_attachments:"Links, downloads and attachments",
      impersonation_and_deception:"Impersonation and deception",
      delivery_customs_and_order_scams:"Delivery, customs and order scams",
      employment_and_business_opportunities:"Employment and business offers",
      health_adult_and_personal_claims:"Health and personal claims",
      charity_emergency_and_emotional_pressure:"Charity and emotional pressure",
      suspicious_sender_and_message_patterns:"Suspicious sender and message patterns"
    };
    if(!matches.length){
      const empty=document.createElement("p");
      empty.className="sidebar-empty";
      empty.textContent="No words from the current spam indicator list were found.";
      groups.append(empty);
    }else{
      Object.keys(categoryNames).forEach(category=>{
        const items=matches.filter(item=>item.category===category);
        if(!items.length)return;
        const section=document.createElement("section");
        section.className="spam-word-category "+category;
        const heading=document.createElement("h3");
        heading.textContent=categoryNames[category];
        const chips=document.createElement("div");
        chips.className="spam-word-chips";
        items.forEach(item=>{
          const chip=document.createElement("span");
          chip.className="spam-word-chip";
          chip.textContent=item.term;
          const source=document.createElement("small");
          source.textContent=(item.locations||[]).map(value=>value==="subject"?"Subject":"Content").join(" · ");
          chip.append(source);
          chips.append(chip);
        });
        section.append(heading,chips);
        groups.append(section);
      });
    }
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
