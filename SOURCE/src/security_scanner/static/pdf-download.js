(() => {
  const buttons=document.querySelectorAll("[data-pdf-download],#release-pdf"), s=document.getElementById("release-pdf-status");
  if(!buttons.length||!s)return;
  const en=document.documentElement.lang==="en";
  buttons.forEach(b=>b.addEventListener("click",async()=>{
    buttons.forEach(x=>x.disabled=true);s.textContent=en?"Preparing PDF…":"PDF hazırlanıyor…";
    try{
      const url=new URL(b.dataset.url,location.origin);
      // Report timezone comes from the saved application setting (server-side).
      const r=await fetch(url,{signal:AbortSignal.timeout(85000)});
      if(r.status===503){s.textContent=en?"Install the local PDF renderer (see guide).":"Yerel PDF üreticisini kurun (bkz. kılavuz)."; return;}
      if(!r.ok||!r.headers.get("Content-Type")?.startsWith("application/pdf"))throw Error();
      const blob=await r.blob();
      if(blob.size<1024||await blob.slice(0,5).text()!=="%PDF-"||!(await blob.slice(-256).text()).trimEnd().endsWith("%%EOF"))throw Error();
      const href=URL.createObjectURL(blob), a=document.createElement("a");
      a.href=href;a.download=r.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1]||"SecureOrNot.pdf";
      document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(href),60000);
      s.textContent=en?"PDF downloaded.":"PDF indirildi.";
    }catch(_){s.textContent=en?"PDF unavailable; no file was downloaded.":"PDF oluşturulamadı; dosya indirilmedi.";}
    finally{buttons.forEach(x=>x.disabled=false);}
  }));
})();
