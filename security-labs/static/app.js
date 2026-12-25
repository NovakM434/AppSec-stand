(function(){
 var t=localStorage.getItem("theme");
 if(t)document.documentElement.setAttribute("data-theme",t);
 document.addEventListener("click",function(e){
  var el=e.target;
  if(el.classList.contains("copy")){
   var c=el.parentNode.querySelector("code").textContent;
   navigator.clipboard.writeText(c);el.textContent="Скопировано";
   setTimeout(function(){el.textContent="Копировать"},1200);
  }
  if(el.id==="theme"){
   var cur=document.documentElement.getAttribute("data-theme")||
    (matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");
   var next=cur==="dark"?"light":"dark";
   document.documentElement.setAttribute("data-theme",next);localStorage.setItem("theme",next);
  }
 });
})();
