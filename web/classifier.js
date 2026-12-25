// Lightweight multi-page navigation: each tool has its own URL and view.
(function(){
  const allowed=["dashboard","email","email-finder","classifier","security","dns","authentication","phishing","attachments","reports","linkedin-scraper","linkedin-profile-data"];
  function current(){const value=new URLSearchParams(location.search).get("page")||"dashboard";return allowed.includes(value)?value:"dashboard";}
  function render(){
    const page=current();
    document.body.dataset.page=page;
    const linkedinPanel=document.getElementById("linkedin-scraper-panel");
    if(linkedinPanel) linkedinPanel.style.setProperty("display",page==="linkedin-scraper"?"block":"none","important");
    const linkedinDataPanel=document.getElementById("linkedin-profile-data-panel");
    if(linkedinDataPanel) linkedinDataPanel.style.setProperty("display",page==="linkedin-profile-data"?"block":"none","important");
    document.querySelectorAll("[data-page-link]").forEach(link=>{
      const active=link.dataset.pageLink===page;
      link.classList.toggle("active",active);
      if(active) link.setAttribute("aria-current","page"); else link.removeAttribute("aria-current");
    });
    const titles={dashboard:"Email Intelligence Workspace",email:"Email validation","email-finder":"Email Finder",classifier:"Spam email classifier",security:"Sender & link security",dns:"Domain DNS security",authentication:"Email authentication",phishing:"Phishing detection",attachments:"Attachment security",reports:"Scan reports","linkedin-scraper":"LinkedIn profile link scraper","linkedin-profile-data":"LinkedIn profile data extractor"};
    const descriptions={
      dashboard:"Choose a focused tool for email validation, spam classification and message security analysis.",
      email:"Check address syntax and public domain mail-routing records. Individual mailbox existence and recent activity remain unverified.",
      "email-finder":"Generate likely business email address formats from a person’s name and company domain. Mailbox existence is not confirmed.",
      classifier:"Analyze a message with machine learning, review spam probabilities and inspect contextual phrase matches.",
      security:"Inspect sender patterns, suspicious domains, embedded links and redirect destinations in one focused report.",
      dns:"Review the sender domain's public MX, SPF and DMARC DNS configuration.",
      authentication:"Parse the receiving mail server's reported SPF, DKIM and DMARC results from original message headers.",
      phishing:"Review offline signals for credential requests, payment pressure, urgency and impersonation language.",
      attachments:"Inspect attachment filenames and related message language without uploading or opening files.",
      reports:"Review aggregate classification counters and recent privacy-minimized scan summaries stored only in this browser.",
      "linkedin-scraper":"Extract LinkedIn profile links visible in the HTML returned by publicly accessible LinkedIn pages. No login or access-control bypass.",
      "linkedin-profile-data":"Inspect publicly exposed LinkedIn profile metadata or import authorized profile data from a CSV export."
    };
    const heading=document.querySelector(".hero h1");
    const intro=document.querySelector(".hero .intro");
    if(heading) heading.textContent=titles[page];
    if(intro) intro.textContent=descriptions[page];
    document.title=titles[page]+" | Synvoraith AI Labs";
  }
  document.addEventListener("click",event=>{
    const link=event.target.closest("[data-page-link]");
    if(!link||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey) return;
    event.preventDefault();history.pushState({}, "", link.href);render();window.scrollTo({top:0,behavior:"smooth"});
  });
  window.addEventListener("popstate",render);
  render();
})();
const $=id=>document.getElementById(id);
const classifierForm=$("form");
const messageBody=$("body");
const emailForm=$("email-check-form");
const emailFinderForm=$("email-finder-form");
$("email-finder-example").addEventListener("click",()=>{
  $("finder-company-domain").value="apple.com";
  $("finder-company-domain").focus();
});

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
    mailbox:"Individual mailbox",
    recent_activity:"Recent sending / receiving activity"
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

async function refreshMailboxActivityStatus(){
  const button=$("mailbox-status-refresh");
  const note=$("mailbox-activity-note");
  const states={not_configured:"NOT CONFIGURED",invalid_configuration:"CONFIGURATION NEEDS REVIEW",credentials_missing:"CREDENTIALS MISSING",oauth_setup_required:"OAUTH SETUP REQUIRED",not_implemented:"NOT IMPLEMENTED"};
  if(!button||!note)return;
  button.disabled=true;note.textContent="Checking application setup only; no inbox is accessed…";
  try{
    const response=await fetch("/api/mailbox-activity/status",{headers:{"Accept":"application/json"}});
    const data=await response.json();
    if(!response.ok)throw Error(data.detail||"Unable to read connection status.");
    const selected=(data.provider||"").toLowerCase();
    [["gmail","gmail-connection-state"],["outlook","outlook-connection-state"]].forEach(([key,id])=>{
      const target=$(id);
      if(!target)return;
      if(key==="gmail")target.textContent="NOT IMPLEMENTED";
      else if(!selected)target.textContent="NOT CONFIGURED";
      else if(key!==selected)target.textContent="NOT SELECTED";
      else target.textContent=states[data.status]||"STATUS UNKNOWN";
    });
    note.textContent=(data.message||"Setup status retrieved.")+" Authorization: "+(data.authorization||"not_started")+". Mailbox activity: "+(data.activity||"unknown")+". No messages are read by this status endpoint.";
    const connectButton=$("outlook-connect-button");
    if(connectButton)connectButton.disabled=!(selected==="outlook"&&data.status==="oauth_setup_required");
    await refreshOutlookConnectionState();
  }catch(error){
    ["gmail-connection-state","outlook-connection-state"].forEach(id=>{if($(id))$(id).textContent="STATUS UNAVAILABLE";});
    note.textContent=error.message||"Connection status is currently unavailable.";
  }finally{button.disabled=false;}
}

async function refreshOutlookConnectionState(){
  const connectButton=$("outlook-connect-button");
  const disconnectForm=$("outlook-disconnect-form");
  const target=$("outlook-connection-state");
  if(!connectButton||!target)return;
  try{
    const response=await fetch("/api/mailbox-activity/outlook/connection",{headers:{"Accept":"application/json"}});
    const data=await response.json();
    if(!response.ok)throw Error("Unable to read Outlook connection.");
    const activityButton=$("outlook-activity-refresh");
    if(data.connected){
      target.textContent="CONNECTED · "+(data.account||"Mailbox owner");
      connectButton.classList.add("hide");
      if(disconnectForm)disconnectForm.classList.remove("hide");
      if(activityButton)activityButton.disabled=false;
    }else{
      if(!connectButton.disabled)connectButton.classList.remove("hide");
      if(disconnectForm)disconnectForm.classList.add("hide");
      if(activityButton)activityButton.disabled=true;
      const result=$("outlook-activity-result");
      if(result)result.textContent="Connect your own Outlook mailbox before checking recent activity.";
    }
  }catch(error){
    target.textContent="CONNECTION STATUS UNAVAILABLE";
  }
}
async function checkOutlookRecentActivity(){
  const button=$("outlook-activity-refresh");
  const result=$("outlook-activity-result");
  if(!button||!result)return;
  button.disabled=true;result.textContent="Checking only Inbox and Sent Items timestamps for the last 30 days…";
  try{
    const response=await fetch("/api/mailbox-activity/outlook/activity",{headers:{"Accept":"application/json"}});
    const data=await response.json();
    if(!response.ok)throw Error(data.detail||"Unable to check Outlook activity.");
    if(data.activity==="recent_activity"){
      const received=data.last_received_at?"Last received: "+data.last_received_at:"No recent incoming message found.";
      const sent=data.last_sent_at?"Last sent: "+data.last_sent_at:"No recent sent message found.";
      result.textContent=received+" · "+sent+" · "+(data.message||"");
    }else{
      result.textContent=(data.message||"Activity remains unknown.")+" Status: "+(data.activity||"unknown")+".";
    }
  }catch(error){result.textContent=error.message||"Outlook activity is currently unavailable.";}
  finally{button.disabled=false;}
}
const outlookActivityButton=$("outlook-activity-refresh");
if(outlookActivityButton)outlookActivityButton.addEventListener("click",checkOutlookRecentActivity);
const outlookConnectButton=$("outlook-connect-button");
if(outlookConnectButton)outlookConnectButton.addEventListener("click",()=>{window.location.href="/api/mailbox-activity/outlook/connect";});

const mailboxRefreshButton=$("mailbox-status-refresh");
if(mailboxRefreshButton)mailboxRefreshButton.addEventListener("click",refreshMailboxActivityStatus);
if($("mailbox-activity-panel"))refreshMailboxActivityStatus();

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

emailFinderForm.addEventListener("submit",async event=>{
  event.preventDefault();
  const button=$("email-finder-button");
  const error=$("email-finder-error");
  const results=$("email-finder-results");
  error.classList.add("hide");
  results.classList.add("hide");
  button.disabled=true;
  button.textContent="Searching official website…";
  try{
    const data=await post("/api/email/find-public",{
      company_domain:$("finder-company-domain").value
    });
    $("finder-domain-status").textContent=String(data.domain_status||"unknown").replaceAll("_"," ").toUpperCase();
    $("finder-summary-text").textContent=data.summary||data.domain_detail||"No domain result is available.";
    $("finder-privacy-note").textContent=data.privacy||"No mailbox was accessed.";
    const body=$("finder-candidate-rows");
    body.replaceChildren();
    (data.candidates||[]).forEach(candidate=>{
      const row=document.createElement("tr");
      const format=document.createElement("td");
      format.textContent="PUBLICLY LISTED";
      const address=document.createElement("td");
      address.className="finder-address";
      address.textContent=candidate.email||"";
      const syntax=document.createElement("td");
      syntax.textContent=String(candidate.syntax_status||"unknown").replaceAll("_"," ").toUpperCase();
      const domain=document.createElement("td");
      domain.textContent=String(candidate.domain_status||"unknown").replaceAll("_"," ").toUpperCase();
      const mailbox=document.createElement("td");
      mailbox.textContent="NOT VERIFIED";
      mailbox.title=candidate.mailbox_detail||"Mailbox existence has not been confirmed.";
      const source=document.createElement("td");
      source.className="finder-source";
      (candidate.source_urls||[]).forEach((url,index)=>{
        if(index) source.append(document.createTextNode(" · "));
        const link=document.createElement("a");
        link.href=url;
        link.target="_blank";
        link.rel="noopener noreferrer";
        link.textContent=new URL(url).pathname||"/";
        source.append(link);
      });
      const action=document.createElement("td");
      const copy=document.createElement("button");
      copy.type="button";
      copy.className="finder-copy";
      copy.textContent="Copy";
      copy.addEventListener("click",async()=>{
        try{
          await navigator.clipboard.writeText(candidate.email||"");
          copy.textContent="Copied";
          setTimeout(()=>{copy.textContent="Copy";},1200);
        }catch(_error){copy.textContent="Copy unavailable";}
      });
      action.append(copy);
      row.append(format,address,syntax,domain,mailbox,source,action);
      body.append(row);
    });
    results.classList.remove("hide");
  }catch(problem){
    error.textContent=problem.message||"Unable to search public company pages.";
    error.classList.remove("hide");
  }finally{
    button.disabled=false;
    button.textContent="Inspect / extract profile data ↗";
  }
});

const linkedinCsvFile=$("linkedin-csv-file");
if(linkedinCsvFile){
  linkedinCsvFile.addEventListener("change",async()=>{
    const file=linkedinCsvFile.files&&linkedinCsvFile.files[0];
    const status=$("linkedin-csv-status");
    if(!file)return;
    if(file.size>5*1024*1024){
      status.textContent="CSV is larger than 5 MB. Choose a smaller export.";
      linkedinCsvFile.value="";
      return;
    }
    try{
      const content=await file.text();
      const pattern=new RegExp("https?://(?:[a-z0-9-]+\\.)?linkedin\\.com/(?:in|pub)/[^\\s,]+","gi");
      const matches=content.match(pattern)||[];
      const urls=[...new Set(matches.map(value=>value.replace(/[),.;]+$/g,"").replace(/["\']+$/g,"").trim()))];
      if(!urls.length){
        status.textContent="No LinkedIn /in/ or /pub/ profile URLs were found in this CSV.";
        return;
      }
      if(urls.length>500){
        status.textContent="Found "+urls.length+" profile URLs. This importer accepts up to 500 per batch; split the CSV into smaller files.";
        return;
      }
      $("linkedin-page-urls").value=urls.join("\n");
      status.textContent="Imported "+urls.length+" unique LinkedIn profile URL(s) from "+file.name+". Review the links, then select Import / validate profile links.";
    }catch(_error){
      status.textContent="Could not read this CSV file. Try exporting it as UTF-8 CSV.";
    }
  });
}
const linkedinScraperForm=$("linkedin-scraper-form");
if(linkedinScraperForm){
  linkedinScraperForm.addEventListener("submit",async event=>{
    event.preventDefault();
    const button=$("linkedin-scraper-button");
    const error=$("linkedin-scraper-error");
    const results=$("linkedin-scraper-results");
    error.classList.add("hide");
    results.classList.add("hide");
    const pageUrls=$("linkedin-page-urls").value.split(/\r?\n/).map(value=>value.trim()).filter(Boolean);
    if(!pageUrls.length||pageUrls.length>500){
      error.textContent="Enter between one and 500 LinkedIn profile URLs, one per line. Only five non-profile pages can be inspected at once.";
      error.classList.remove("hide");
      return;
    }
    button.disabled=true;
    button.textContent="Importing profile URLs…";
    try{
      const data=await post("/api/linkedin/extract-profile-links",{page_urls:pageUrls});
      $("linkedin-profile-count").textContent=String(data.profile_count||0);
      $("linkedin-scraper-summary").textContent=(data.pages_scanned||0)+" submitted entries processed. "+(data.profile_count||0)+" unique profile URLs collected.";
      $("linkedin-scraper-privacy").textContent=data.privacy||"Public page content only.";
      const links=$("linkedin-profile-links");
      links.replaceChildren();
      (data.profile_links||[]).forEach(url=>{
        const row=document.createElement("div");
        row.className="linkedin-profile-link";
        const anchor=document.createElement("a");
        anchor.href=url;
        anchor.target="_blank";
        anchor.rel="noopener noreferrer";
        anchor.textContent=url;
        const copy=document.createElement("button");
        copy.type="button";
        copy.className="finder-copy";
        copy.textContent="Copy";
        copy.addEventListener("click",async()=>{
          try{await navigator.clipboard.writeText(url);copy.textContent="Copied";}
          catch(_error){copy.textContent="Copy unavailable";}
        });
        row.append(anchor,copy);
        links.append(row);
      });
      if(!(data.profile_links||[]).length){
        const empty=document.createElement("p");
        empty.className="sidebar-empty";
        empty.textContent=(data.pages||[]).some(page=>page.status==="search_page_not_supported")?"LinkedIn People search results cannot be collected automatically by this tool. See the page status below for details.":"No profile URLs were supplied or found in accessible public page HTML.";
        links.append(empty);
      }
      const pages=$("linkedin-page-results");
      pages.replaceChildren();
      const profileUrls=data.profile_links||[];
      results.classList.remove("hide");
      if(profileUrls.length){
        const inspectUrls=profileUrls.slice(0,10);
        const heading=document.createElement("h3");
        heading.textContent="Profile data inspection (maximum 10 per submission)";
        pages.append(heading);
        const progress=document.createElement("p");
        progress.className="privacy";
        progress.textContent="Collected "+profileUrls.length+" profile URL(s). Inspecting public profile metadata for "+inspectUrls.length+" URL(s)…";
        pages.append(progress);
        const cards=new Map();
        inspectUrls.forEach(url=>{
          const item=document.createElement("div");
          item.className="linkedin-page-result";
          const link=document.createElement("a");
          link.href=url;
          link.target="_blank";
          link.rel="noopener noreferrer";
          link.textContent=url;
          const status=document.createElement("b");
          status.textContent="INSPECTING…";
          const details=document.createElement("p");
          details.textContent="Waiting for the public profile response.";
          item.append(link,status,details);
          pages.append(item);
          cards.set(url,{status,details});
        });
        if(profileUrls.length>10){
          const limit=document.createElement("p");
          limit.className="privacy";
          limit.textContent="Another "+(profileUrls.length-10)+" profile URL(s) were collected but not inspected. Public profile inspection is limited to 10 URLs per submission.";
          pages.append(limit);
        }
        try{
          const inspected=await post("/api/linkedin/inspect-profiles",{profile_urls:inspectUrls});
          (inspected.records||[]).forEach(record=>{
            const card=cards.get(record.profile_url);
            if(!card)return;
            card.status.textContent=String(record.status||"unknown").replaceAll("_"," ").toUpperCase();
            card.details.textContent=[
              record.full_name&&("Name: "+record.full_name),
              record.headline&&("Headline: "+record.headline),
              record.company&&("Company: "+record.company),
              record.location&&("Location: "+record.location),
              record.message
            ].filter(Boolean).join(" · ")||"No profile fields were returned.";
          });
          progress.textContent="Inspection finished. Public profile data extracted: "+(inspected.extracted||0)+"; restricted: "+(inspected.restricted||0)+".";
          $("linkedin-scraper-summary").textContent+=" Public profile data extracted: "+(inspected.extracted||0)+"; restricted: "+(inspected.restricted||0)+".";
        }catch(inspectProblem){
          progress.textContent="Profile inspection could not be completed: "+(inspectProblem.message||"request failed")+". The profile URLs above were collected successfully. Try again later or use the authorized CSV / pasted-profile-text importer.";
          progress.classList.add("inspection-warning");
          cards.forEach(card=>{
            card.status.textContent="INSPECTION FAILED";
            card.details.textContent="The profile URL was collected, but profile data was not extracted. "+(inspectProblem.message||"The inspection request failed.");
          });
        }
      }else{
        const empty=document.createElement("p");
        empty.className="sidebar-empty";
        empty.textContent="No profile URLs were collected, so no profile inspection was attempted.";
        pages.append(empty);
      }
      (data.pages||[]).forEach(page=>{
        const item=document.createElement("div");
        item.className="linkedin-page-result";
        const url=document.createElement("a");
        url.href=page.page_url;
        url.target="_blank";
        url.rel="noopener noreferrer";
        url.textContent=page.page_url;
        const status=document.createElement("b");
        status.textContent=String(page.status||"unknown").replaceAll("_"," ").toUpperCase();
        const note=document.createElement("p");
        note.textContent=page.message||"";
        item.append(url,status,note);
        pages.append(item);
      });
      results.classList.remove("hide");
    }catch(problem){
      error.textContent=problem.message||"Unable to inspect the submitted LinkedIn pages.";
      error.classList.remove("hide");
    }finally{
      button.disabled=false;
      button.textContent="Inspect / extract profile data ↗";
    }
  });
}
const copyLinkedinAll=$("linkedin-copy-all");
if(copyLinkedinAll)copyLinkedinAll.addEventListener("click",async()=>{
  const links=[...$("linkedin-profile-links").querySelectorAll("a")].map(link=>link.href);
  if(!links.length)return;
  try{await navigator.clipboard.writeText(links.join("\n"));copyLinkedinAll.textContent="Copied";}
  catch(_error){copyLinkedinAll.textContent="Copy unavailable";}
});


let linkedinProfileDataRecords=[];
function renderLinkedInProfileData(records){
  linkedinProfileDataRecords=Array.isArray(records)?records:[];
  const body=$("linkedin-profile-data-rows");
  if(!body)return;
  body.replaceChildren();
  linkedinProfileDataRecords.forEach(record=>{
    const row=document.createElement("tr");
    const values=["full_name","headline","company","location","email"];
    values.forEach(key=>{
      const cell=document.createElement("td");
      cell.textContent=String(record[key]||"—");
      row.append(cell);
    });
    const profileCell=document.createElement("td");
    if(record.profile_url){
      const link=document.createElement("a");
      link.href=record.profile_url;link.target="_blank";link.rel="noopener noreferrer";link.textContent="Open profile";
      profileCell.append(link);
    }else profileCell.textContent="—";
    row.append(profileCell);
    const connectionDateCell=document.createElement("td");
    connectionDateCell.textContent=String(record.connection_date||"—");
    row.append(connectionDateCell);
    const sourceCell=document.createElement("td");
    const sourceLabels={linkedin_connections_csv:"Connections CSV",authorized_csv_import:"Authorized CSV",public_profile_html:"Public HTML",user_pasted_profile_text:"Pasted profile text"};
    sourceCell.textContent=sourceLabels[record.source]||String(record.source||"Unknown").replaceAll("_"," ");
    row.append(sourceCell);
    const statusCell=document.createElement("td");
    const statusLabel=document.createElement("span");
    statusLabel.textContent=String(record.status||"imported").replaceAll("_"," ");
    statusCell.append(statusLabel);
    if(record.data_context){
      const contextNote=document.createElement("small");
      contextNote.className="linkedin-data-context";
      contextNote.textContent=record.data_context;
      statusCell.append(contextNote);
    }
    row.append(statusCell);
    const detailsCell=document.createElement("td");
    const detailGroups=["experience","education","skills"].filter(key=>Array.isArray(record[key])&&record[key].length);
    const experienceEntries=Array.isArray(record.experience_entries)?record.experience_entries:[];
    if(detailGroups.length||experienceEntries.length){
      const details=document.createElement("details");
      const summary=document.createElement("summary");
      const detailCount=detailGroups.reduce((count,key)=>count+record[key].length,0)+experienceEntries.length;
      summary.textContent="View "+detailCount+" details";
      details.append(summary);
      if(experienceEntries.length){
        const heading=document.createElement("strong");
        heading.textContent="Structured experience";
        details.append(heading);
        const list=document.createElement("ul");
        experienceEntries.forEach(entry=>{
          const item=document.createElement("li");
          item.textContent=[entry.title,entry.company,entry.date_range,entry.location].filter(Boolean).join(" · ");
          list.append(item);
        });
        details.append(list);
      }
      detailGroups.forEach(key=>{
        const heading=document.createElement("strong");
        heading.textContent=key.charAt(0).toUpperCase()+key.slice(1);
        const list=document.createElement("ul");
        record[key].forEach(value=>{const item=document.createElement("li");item.textContent=String(value);list.append(item);});
        details.append(heading,list);
      });
      detailsCell.append(details);
    }else detailsCell.textContent="Not present in supplied text";
    row.append(detailsCell);
    body.append(row);
  });
  $("linkedin-profile-data-count").textContent=String(linkedinProfileDataRecords.length);
  $("linkedin-profile-data-results").classList.toggle("hide",linkedinProfileDataRecords.length===0);
}
const profileCsvInput=$("linkedin-profile-csv");
if(profileCsvInput)profileCsvInput.addEventListener("change",async()=>{
  const file=profileCsvInput.files&&profileCsvInput.files[0];
  const status=$("linkedin-profile-csv-status");
  if(!file)return;
  if(file.size>5*1024*1024){status.textContent="CSV exceeds the 5 MB limit.";profileCsvInput.value="";return;}
  status.textContent="Reading authorized CSV…";
  try{
    const csvText=await file.text();
    const data=await post("/api/linkedin/import-profile-csv",{csv_text:csvText});
    renderLinkedInProfileData(data.records||[]);
    $("linkedin-profile-data-summary").textContent=(data.record_count||0)+" unique records imported from "+file.name+".";
    $("linkedin-profile-data-note").textContent=data.fields_note||"Only fields present in the CSV were imported.";
    status.textContent="Imported "+(data.record_count||0)+" profile/contact record(s).";
  }catch(problem){status.textContent=problem.message||"Could not import this CSV.";}
});
const pastedProfileButton=$("linkedin-profile-paste-button");
if(pastedProfileButton)pastedProfileButton.addEventListener("click",async()=>{
  const text=$("linkedin-profile-pasted-text").value.trim();
  const status=$("linkedin-profile-paste-status");
  const error=$("linkedin-profile-data-error");
  error.classList.add("hide");
  if(!text){status.textContent="Paste visible LinkedIn profile text first.";return;}
  pastedProfileButton.disabled=true;
  pastedProfileButton.textContent="Extracting pasted text…";
  status.textContent="Parsing the text you supplied…";
  try{
    const data=await post("/api/linkedin/parse-profile-text",{profile_text:text});
    renderLinkedInProfileData(data.records||[]);
    $("linkedin-profile-data-summary").textContent="Extracted "+(data.record_count||0)+" record from text you pasted.";
    $("linkedin-profile-data-note").textContent=data.message||"Verify the parsed fields against the original profile.";
    status.textContent="Extraction complete. Review the fields below; no live LinkedIn request was made.";
  }catch(problem){
    status.textContent=problem.message||"Could not parse the pasted profile text.";
  }finally{
    pastedProfileButton.disabled=false;
    pastedProfileButton.textContent="Extract from pasted text ↗";
  }
});
const profileInspectForm=$("linkedin-profile-inspect-form");
if(profileInspectForm)profileInspectForm.addEventListener("submit",async event=>{
  event.preventDefault();
  const button=$("linkedin-profile-inspect-button");
  const error=$("linkedin-profile-data-error");
  error.classList.add("hide");
  const profileUrls=$("linkedin-profile-urls").value.split(/\r?\n/).map(value=>value.trim()).filter(Boolean);
  if(!profileUrls.length||profileUrls.length>10){error.textContent="Enter between one and 10 LinkedIn profile URLs.";error.classList.remove("hide");return;}
  button.disabled=true;button.textContent="Inspecting public metadata…";
  try{
    const data=await post("/api/linkedin/inspect-profiles",{profile_urls:profileUrls});
    const records=(data.records||[]).map(record=>({...record,source:record.source||"public_profile_html"}));
    renderLinkedInProfileData(records);
    $("linkedin-profile-data-summary").textContent=(data.extracted||0)+" profile(s) exposed usable public metadata; "+(data.restricted||0)+" restricted or blocked.";
    $("linkedin-profile-data-note").textContent=data.privacy||"Public metadata only. Empty fields mean the information was not exposed.";
    if(!records.length){error.textContent="No profile results were returned.";error.classList.remove("hide");}
  }catch(problem){error.textContent=problem.message||"Unable to inspect these public profiles.";error.classList.remove("hide");}
  finally{button.disabled=false;button.textContent="Inspect public profile data ↗";}
});
const profileDataExport=$("linkedin-profile-data-export");
if(profileDataExport)profileDataExport.addEventListener("click",()=>{
  if(!linkedinProfileDataRecords.length)return;
  const fields=["full_name","headline","company","location","email","profile_url","connection_date","source","status","data_context","experience","education","skills","experience_entries"];
  const quote=value=>'"'+String(value??"").replaceAll('"','""')+'"';
  const csv=[fields.join(","),...linkedinProfileDataRecords.map(record=>fields.map(key=>quote(Array.isArray(record[key])?record[key].join(" | "):record[key])).join(","))].join("\r\n");
  const blob=new Blob(["\ufeff",csv],{type:"text/csv;charset=utf-8"});
  const url=URL.createObjectURL(blob);
  const anchor=document.createElement("a");anchor.href=url;anchor.download="synvoraith-linkedin-profile-data.csv";
  document.body.append(anchor);anchor.click();anchor.remove();URL.revokeObjectURL(url);
});

const HISTORY_KEY="synvoraith.scanHistory.v1";

function readScanHistory(){
  try{
    const value=JSON.parse(localStorage.getItem(HISTORY_KEY)||"[]");
    return Array.isArray(value)?value.filter(item=>item&&typeof item==="object"):[];
  }catch(_error){return [];}
}

function saveScanSummary(data){
  const history=readScanHistory();
  const record={
    createdAt:new Date().toISOString(),
    label:String(data.label||"UNKNOWN"),
    spamProbability:Number(data.spam_probability||0),
    riskScore:Number((data.risk_analysis||{}).score||0),
    riskLevel:String((data.risk_analysis||{}).level||"unknown"),
    phishingLevel:String((data.phishing_analysis||{}).level||"unknown"),
    urlCount:Number((((data.security_checks||{}).links)||{}).count||0),
    attachmentCount:Number(((data.attachment_analysis||{}).attachment_count)||0)
  };
  try{localStorage.setItem(HISTORY_KEY,JSON.stringify([record,...history].slice(0,30)));}
  catch(_error){/* Private browsing or storage limits may disable local history. */}
}

function renderScanHistory(){
  const container=$("history-list");
  if(!container)return;
  container.replaceChildren();
  const history=readScanHistory();
  if(!history.length){
    const empty=document.createElement("p");
    empty.className="history-empty";
    empty.textContent="No saved scan summaries yet. Run a classification to create your first report entry.";
    container.append(empty);
    return;
  }
  history.forEach(record=>{
    const row=document.createElement("article");
    row.className="history-row";
    const date=document.createElement("div");
    const dateStrong=document.createElement("strong");
    const parsedDate=new Date(record.createdAt);
    dateStrong.textContent=Number.isNaN(parsedDate.getTime())?"Saved scan":parsedDate.toLocaleString();
    const dateSmall=document.createElement("small");
    dateSmall.textContent="LOCAL BROWSER RECORD";
    date.append(dateStrong,dateSmall);
    row.append(date);
    const addMetric=(label,value)=>{
      const cell=document.createElement("div");
      cell.className="history-metric";
      const name=document.createElement("small");
      name.textContent=label.toUpperCase();
      const result=document.createElement("strong");
      result.textContent=String(value);
      cell.append(name,result);
      row.append(cell);
    };
    addMetric("Classification",record.label||"UNKNOWN");
    addMetric("Spam probability",Number(record.spamProbability||0).toFixed(1)+"%");
    addMetric("Context risk",String(record.riskLevel||"unknown").toUpperCase()+" · "+Number(record.riskScore||0)+"/100");
    addMetric("Phishing",String(record.phishingLevel||"unknown").toUpperCase());
    addMetric("URLs",Number(record.urlCount||0));
    addMetric("Attachments",Number(record.attachmentCount||0));
    container.append(row);
  });
}

const clearHistoryButton=$("clear-history");
if(clearHistoryButton){
  clearHistoryButton.addEventListener("click",()=>{
    try{localStorage.removeItem(HISTORY_KEY);}catch(_error){}
    renderScanHistory();
  });
}

function formatMetric(value){
  if(value===null||value===undefined||value==="")return "—";
  return Number.isFinite(Number(value))?((Number(value)*100).toFixed(1)+"%"):"—";
}

function renderModelEvaluation(evaluation){
  const panel=$("model-evaluation");
  if(!panel)return;
  if(!evaluation){
    $("evaluation-unavailable").classList.remove("hide");
    $("evaluation-method").textContent="METRICS UNAVAILABLE";
    return;
  }
  $("evaluation-unavailable").classList.add("hide");
  $("evaluation-method").textContent=String(evaluation.evaluation_method||"HOLDOUT EVALUATION").toUpperCase();
  $("evaluation-dataset").textContent=evaluation.dataset||"Public training dataset";
  $("metric-accuracy").textContent=formatMetric(evaluation.holdout_accuracy);
  $("metric-balanced").textContent=formatMetric(evaluation.balanced_accuracy);
  $("metric-spam-precision").textContent=formatMetric(evaluation.spam_precision);
  $("metric-spam-recall").textContent=formatMetric(evaluation.spam_recall);
  $("metric-spam-f1").textContent=formatMetric(evaluation.spam_f1);
  $("metric-legitimate-f1").textContent=formatMetric(evaluation.legitimate_f1);
  const training=Number(evaluation.training_emails);
  const testing=Number(evaluation.test_emails);
  $("evaluation-sample").textContent=Number.isFinite(training)&&Number.isFinite(testing)
    ? training.toLocaleString()+" training emails · "+testing.toLocaleString()+" held-out test emails"
    : "Training and test sample sizes are not available.";
  const matrix=evaluation.confusion_matrix||{};
  const values=matrix.matrix;
  if(Array.isArray(values)&&values.length===2&&values.every(row=>Array.isArray(row)&&row.length===2)){
    $("cm-tn").textContent=Number(values[0][0]).toLocaleString();
    $("cm-fp").textContent=Number(values[0][1]).toLocaleString();
    $("cm-fn").textContent=Number(values[1][0]).toLocaleString();
    $("cm-tp").textContent=Number(values[1][1]).toLocaleString();
    $("confusion-summary").textContent=
      "False positives: "+Number(matrix.false_positive??values[0][1]).toLocaleString()
      +" · False negatives: "+Number(matrix.false_negative??values[1][0]).toLocaleString();
  }
  const cv=evaluation.cross_validation;
  if(cv){
    $("cv-method").textContent=cv.method+" · "+Number(cv.emails).toLocaleString()+" training emails";
    $("cv-accuracy").textContent=formatMetric(cv.accuracy);
    $("cv-balanced").textContent=formatMetric(cv.balanced_accuracy);
    const body=$("threshold-analysis-rows");
    body.replaceChildren();
    (cv.threshold_analysis||[]).forEach(row=>{
      const tr=document.createElement("tr");
      [Number(row.threshold).toFixed(2),formatMetric(row.spam_precision),formatMetric(row.spam_recall),
       formatMetric(row.spam_f1),Number(row.false_positives).toLocaleString(),
       Number(row.false_negatives).toLocaleString()].forEach(value=>{
        const td=document.createElement("td");
        td.textContent=value;
        tr.append(td);
      });
      body.append(tr);
    });
  }
  const comparison=evaluation.model_comparison;
  if(comparison){
    $("model-comparison-method").textContent=
      comparison.method+" · "+Number(comparison.emails).toLocaleString()+" training emails · ranked by spam F1, then balanced accuracy";
    const body=$("model-comparison-rows");
    body.replaceChildren();
    (comparison.results||[]).forEach((row,index)=>{
      const tr=document.createElement("tr");
      if(index===0)tr.classList.add("comparison-leader");
      [row.model,formatMetric(row.accuracy),formatMetric(row.balanced_accuracy),
       formatMetric(row.spam_precision),formatMetric(row.spam_recall),formatMetric(row.spam_f1),
       Number(row.fit_time_seconds_per_fold).toFixed(3)].forEach(value=>{
        const td=document.createElement("td");
        td.textContent=value;
        tr.append(td);
      });
      body.append(tr);
    });
  }
}

async function stats(){
  try{
    const response=await fetch("/api/stats");
    if(!response.ok) return;
    const data=await response.json();
    $("total").textContent=data.total;
    $("spam").textContent=data.spam;
    $("ham").textContent=data.legitimate;
    renderModelEvaluation(data.model_evaluation);
  }catch(error){}
}

messageBody.addEventListener("input",()=>{
  $("chars").textContent=messageBody.value.length.toLocaleString()+" / 30,000 characters";
});

function normalizeHighlightText(value, trackPositions=false){
  const normalized=[];
  const positions=[];
  const leet={ "0":"o","1":"i","3":"e","4":"a","5":"s","7":"t","@":"a","$":"s" };
  for(let index=0;index<value.length;index++){
    const character=value[index];
    if(/[\u200b-\u200f\ufeff]/.test(character)) continue;
    if(/[._-]/.test(character)&&index>0&&index<value.length-1&&/[A-Za-z0-9]/.test(value[index-1])&&/[A-Za-z0-9]/.test(value[index+1])) continue;
    const normalizedCharacter=(leet[character]||character).toLowerCase();
    normalized.push(normalizedCharacter);
    if(trackPositions) positions.push(index);
  }
  return trackPositions?{text:normalized.join(""),positions}:{text:normalized.join("")};
}

function renderHighlightedText(container, source, matches, location){
  container.replaceChildren();
  if(!source){
    container.textContent="No text provided.";
    return;
  }
  const relevant=matches.filter(item=>item.term&&(item.locations||[]).includes(location));
  const uniqueTerms=new Map();
  relevant.forEach(item=>{
    const key=normalizeHighlightText(item.term).text;
    if(key&&!uniqueTerms.has(key)) uniqueTerms.set(key,item);
  });
  if(!uniqueTerms.size){
    container.textContent=source;
    return;
  }

  const normalizedSource=normalizeHighlightText(source,true);
  const candidates=[];
  for(const [term,item] of uniqueTerms){
    let offset=0;
    while((offset=normalizedSource.text.indexOf(term,offset))!==-1){
      const before=normalizedSource.text[offset-1]||"";
      const after=normalizedSource.text[offset+term.length]||"";
      const isWordCharacter=character=>/[a-z0-9_]/.test(character);
      if(!isWordCharacter(before)&&!isWordCharacter(after)){
        const first=normalizedSource.positions[offset];
        const last=normalizedSource.positions[offset+term.length-1]+1;
        candidates.push({start:first,end:last,item});
      }
      offset+=Math.max(1,term.length);
    }
  }
  candidates.sort((a,b)=>a.start-b.start||(b.end-b.start)-(a.end-a.start));
  let cursor=0;
  for(const candidate of candidates){
    if(candidate.start<cursor) continue;
    if(candidate.start>cursor) container.append(document.createTextNode(source.slice(cursor,candidate.start)));
    const mark=document.createElement("mark");
    mark.className="email-highlight "+(candidate.item.category||"");
    mark.textContent=source.slice(candidate.start,candidate.end);
    container.append(mark);
    cursor=candidate.end;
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
  $("sender-check-status").textContent="NOT CHECKED";
  $("sender-check-status").className="security-status unknown";
  $("sender-check-summary").textContent="No sender address supplied.";
  $("sender-check-flags").replaceChildren();
  $("link-count").textContent="0";
  $("link-check-summary").textContent="No links checked yet.";
  $("link-check-flags").replaceChildren();
  $("link-host-list").replaceChildren();
  $("url-risk-overall").textContent="NOT ANALYZED";
  $("url-risk-overall").className="security-status unknown";
  $("url-risk-summary").textContent="URL-level risk summaries will appear after message analysis.";
  $("url-risk-high").textContent="0";
  $("url-risk-moderate").textContent="0";
  $("url-risk-low").textContent="0";
  const urlRiskDetailsReset=$("url-risk-details");
  urlRiskDetailsReset.replaceChildren();
  const urlRiskEmpty=document.createElement("p");
  urlRiskEmpty.className="sidebar-empty";
  urlRiskEmpty.textContent="Individual URL findings will appear here after analysis.";
  urlRiskDetailsReset.append(urlRiskEmpty);
  $("url-risk-disclaimer").textContent="Offline rule-based assessment only. Links are never opened and no live reputation or certificate checks are performed.";
  $("phishing-level").textContent="NOT ANALYZED";
  $("phishing-level").className="security-status unknown";
  $("phishing-score").textContent="0/100";
  const phishingSignals=$("phishing-signals");
  phishingSignals.replaceChildren();
  const phishingEmpty=document.createElement("li");
  phishingEmpty.textContent="Phishing indicators will appear after analysis.";
  phishingSignals.append(phishingEmpty);
  $("domain-dns-overall").textContent="NOT ANALYZED";
  $("domain-dns-overall").className="security-status unknown";
  $("domain-dns-summary").textContent="Enter a sender email address to inspect public MX, SPF and DMARC records for its domain.";
  ["mx","spf","dmarc"].forEach(kind=>{
    $("domain-"+kind+"-status").textContent="UNKNOWN";
    $("domain-"+kind+"-status").className="security-status unknown";
    $("domain-"+kind+"-detail").textContent="Not checked.";
    $("domain-"+kind+"-record").textContent="";
  });
  $("domain-dns-signals").replaceChildren();
  $("domain-dns-disclaimer").textContent="Public DNS configuration only. No commercial reputation or blocklist service is queried.";
  $("auth-overall").textContent="NOT PROVIDED";
  $("auth-overall").className="security-status unknown";
  $("auth-summary").textContent="Paste the original Authentication-Results header below to inspect the receiving mail server's reported authentication verdicts.";
  ["spf","dkim","dmarc"].forEach(method=>{
    const status=$("auth-"+method+"-status");
    status.textContent="UNKNOWN";
    status.className="security-status unknown";
    $("auth-"+method+"-details").replaceChildren();
  });
  $("auth-signals").replaceChildren();
  $("auth-disclaimer").textContent="No authentication results are inferred from the sender address alone. Pasted header text is not independently verified.";
  $("attachment-level").textContent="NOT ANALYZED";
  $("attachment-level").className="security-status unknown";
  $("attachment-count").textContent="0";
  $("attachment-summary").textContent="No attachment filenames supplied.";
  $("attachment-results").replaceChildren();
  const attachmentLanguage=$("attachment-language-signals");
  attachmentLanguage.replaceChildren();
  const attachmentEmpty=document.createElement("li");
  attachmentEmpty.textContent="No attachment language analyzed yet.";
  attachmentLanguage.append(attachmentEmpty);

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
      body:JSON.stringify({sender_email:$("sender-email").value,subject:$("subject").value,body:messageBody.value,authentication_headers:$("authentication-headers").value,attachment_names:$("attachment-names").value.split(/\r?\n/).map(name=>name.trim()).filter(Boolean)})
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
    const security=data.security_checks||{};
    const sender=security.sender||{};
    const links=security.links||{};
    const senderStatus=$("sender-check-status");
    senderStatus.textContent=(sender.status||"not_checked").replaceAll("_"," ").toUpperCase();
    senderStatus.className="security-status "+(sender.status||"unknown");
    $("sender-check-summary").textContent=sender.summary||"Sender details were not checked.";
    const senderFlags=$("sender-check-flags");
    senderFlags.replaceChildren();
    (sender.flags||[]).forEach(flag=>{const item=document.createElement("li");item.textContent=flag;senderFlags.append(item);});
    $("link-count").textContent=String(links.count||0);
    $("link-check-summary").textContent=links.summary||"No link analysis available.";
    const linkFlags=$("link-check-flags");
    linkFlags.replaceChildren();
    (links.flags||[]).forEach(flag=>{const item=document.createElement("li");item.textContent=flag;linkFlags.append(item);});
    const urlRisk=data.url_risk_analysis||{};
    const urlRiskOverall=$("url-risk-overall");
    urlRiskOverall.textContent=(urlRisk.overall||"not analyzed").replaceAll("_"," ").toUpperCase();
    urlRiskOverall.className="security-status "+(urlRisk.overall||"unknown");
    $("url-risk-summary").textContent=urlRisk.summary||"No URL risk summary available.";
    $("url-risk-high").textContent=String(urlRisk.high_count||0);
    $("url-risk-moderate").textContent=String(urlRisk.moderate_count||0);
    $("url-risk-low").textContent=String(urlRisk.low_count||0);
    const urlRiskDetails=$("url-risk-details");
    urlRiskDetails.replaceChildren();
    const urlItems=(links.links||[]);
    if(!urlItems.length){
      const empty=document.createElement("p");
      empty.className="sidebar-empty";
      empty.textContent="No URLs were detected in the subject or message.";
      urlRiskDetails.append(empty);
    }
    urlItems.forEach((link,index)=>{
      const card=document.createElement("article");
      card.className="url-risk-item "+(link.risk_level||"unknown");
      const top=document.createElement("div");
      top.className="url-risk-item-heading";
      const host=document.createElement("strong");
      host.textContent=link.host||("URL "+(index+1));
      const status=document.createElement("span");
      status.className="security-status "+(link.risk_level||"unknown");
      status.textContent=(link.risk_level||"unknown").toUpperCase()+" · "+String(link.risk_score??0)+"/100";
      top.append(host,status);
      card.append(top);
      const scheme=document.createElement("p");
      scheme.className="url-risk-scheme";
      scheme.textContent="Scheme: "+(link.scheme||"unknown");
      card.append(scheme);
      if(link.redirect_targets&&link.redirect_targets.length){
        const redirect=document.createElement("p");
        redirect.className="url-risk-scheme";
        redirect.textContent="Unverified redirect destination(s): "+link.redirect_targets.join(", ");
        card.append(redirect);
      }
      const reasons=document.createElement("ul");
      reasons.className="url-risk-reasons";
      const entries=(link.risk_reasons&&link.risk_reasons.length)?link.risk_reasons:(link.flags||[]);
      (entries.length?entries:["No structural warning indicators were detected."]).forEach(reason=>{
        const li=document.createElement("li");
        li.textContent=reason;
        reasons.append(li);
      });
      card.append(reasons);
      urlRiskDetails.append(card);
    });
        $("url-risk-disclaimer").textContent=urlRisk.disclaimer||"Offline structural analysis only; not a safety verdict.";
    const phishing=data.phishing_analysis||{};
    const phishingLevel=$("phishing-level");
    phishingLevel.textContent=(phishing.level||"not analyzed").replaceAll("_"," ").toUpperCase();
    phishingLevel.className="security-status "+(phishing.level||"unknown");
    $("phishing-score").textContent=String(phishing.score||0)+"/100";
    const phishingSignals=$("phishing-signals");
    phishingSignals.replaceChildren();
    (phishing.signals&&phishing.signals.length?phishing.signals:["No phishing text patterns detected."]).forEach(signal=>{
      const item=document.createElement("li");
      item.textContent=signal;
      phishingSignals.append(item);
    });
    const domainDns=data.domain_dns_analysis||{};
    const dnsOverall=$("domain-dns-overall");
    dnsOverall.textContent=(domainDns.overall||domainDns.status||"unknown").replaceAll("_"," ").toUpperCase();
    dnsOverall.className="security-status "+(domainDns.overall||"unknown");
    $("domain-dns-summary").textContent=domainDns.domain
      ?"Public DNS configuration results for "+domainDns.domain+"."
      :"Enter a valid sender email address to inspect its domain.";
    ["mx","spf","dmarc"].forEach(kind=>{
      const check=(domainDns.checks||{})[kind]||{status:"unknown",detail:"Not checked."};
      const status=$("domain-"+kind+"-status");
      status.textContent=(check.status||"unknown").replaceAll("_"," ").toUpperCase();
      status.className="security-status "+(check.status||"unknown");
      $("domain-"+kind+"-detail").textContent=check.detail||"No detail supplied.";
      const record=$("domain-"+kind+"-record");
      if(record) record.textContent=check.record|| (check.policy?"DMARC policy: "+check.policy:"");
    });
    const dnsSignals=$("domain-dns-signals");
    dnsSignals.replaceChildren();
    (domainDns.signals&&domainDns.signals.length?domainDns.signals:["No configuration warnings were reported."]).forEach(signal=>{
      const item=document.createElement("li");
      item.textContent=signal;
      dnsSignals.append(item);
    });
    $("domain-dns-disclaimer").textContent=domainDns.disclaimer||"Public DNS posture only; not a reputation or authenticity verdict.";
    const authentication=data.authentication_analysis||{};
    const authOverall=$("auth-overall");
    authOverall.textContent=(authentication.overall||"unknown").replaceAll("_"," ").toUpperCase();
    authOverall.className="security-status "+(authentication.overall||"unknown");
    $("auth-summary").textContent=authentication.status==="not_provided"
      ?"No original authentication headers supplied. SPF, DKIM and DMARC cannot be determined from the sender address."
      :"Parsed "+(authentication.authentication_results_headers_found||0)+" Authentication-Results header(s) and "+(authentication.received_spf_headers_found||0)+" Received-SPF header(s).";
    ["spf","dkim","dmarc"].forEach(method=>{
      const check=(authentication.checks||{})[method]||{status:"unknown",details:[]};
      const status=$("auth-"+method+"-status");
      status.textContent=(check.status||"unknown").toUpperCase();
      status.className="security-status "+(check.status||"unknown");
      const details=$("auth-"+method+"-details");
      details.replaceChildren();
      (check.details||[]).forEach(detail=>{
        const item=document.createElement("li");
        const properties=Object.entries(detail.properties||{}).map(([key,value])=>key+"="+value).join(" · ");
        item.textContent=(detail.source||detail.authserv_id||"Header result")+": "+detail.status+(properties?" · "+properties:"");
        details.append(item);
      });
      if(!details.childNodes.length){
        const item=document.createElement("li");
        item.textContent="No reported verdict supplied.";
        details.append(item);
      }
    });
    const authSignals=$("auth-signals");
    authSignals.replaceChildren();
    (authentication.signals&&authentication.signals.length?authentication.signals:["No authentication failure indicators were reported."]).forEach(signal=>{
      const item=document.createElement("li");
      item.textContent=signal;
      authSignals.append(item);
    });
    $("auth-disclaimer").textContent=authentication.disclaimer||"Pasted authentication headers are not independently verified.";
    const attachment=data.attachment_analysis||{};
    const attachmentLevel=$("attachment-level");
    attachmentLevel.textContent=(attachment.level||"not analyzed").toUpperCase();
    attachmentLevel.className="security-status "+(attachment.level||"unknown");
    $("attachment-count").textContent=String(attachment.attachment_count||0);
    $("attachment-summary").textContent=(attachment.high_risk_count||0)+" high-risk · "+(attachment.review_count||0)+" review-needed";
    const attachmentResults=$("attachment-results");
    attachmentResults.replaceChildren();
    (attachment.attachments||[]).forEach(file=>{
      const item=document.createElement("li");
      item.textContent=file.filename+" ("+(file.extension||"no extension")+") — "+(file.risk||"unknown").replaceAll("_"," ")+((file.flags||[]).length?": "+file.flags.join(" "):" — no obvious filename flags");
      attachmentResults.append(item);
    });
    const attachmentLanguage=$("attachment-language-signals");
    attachmentLanguage.replaceChildren();
    (attachment.social_engineering_signals&&attachment.social_engineering_signals.length?attachment.social_engineering_signals:["No attachment-related social engineering phrases detected."]).forEach(signal=>{
      const item=document.createElement("li");
      item.textContent=signal;
      attachmentLanguage.append(item);
    });
    const linkHosts=$("link-host-list");
    linkHosts.replaceChildren();
    (links.links||[]).forEach(link=>{
      const item=document.createElement("li");
      item.textContent=(link.host||"Unknown host")+((link.flags||[]).length?" — "+link.flags.join(" "):" — no obvious URL pattern flags");
      linkHosts.append(item);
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
    saveScanSummary(data);
    renderScanHistory();
    stats();
  }catch(problem){
    console.error("Classifier submission error:",problem&&problem.stack?problem.stack:problem);
    $("error").textContent=problem.message;
    view("error");
  }finally{
    $("submit").disabled=false;
  }
});

stats();
renderScanHistory();
