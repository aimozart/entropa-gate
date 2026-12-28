(function(){
"use strict";
var WASM_B64="@WASM_B64@";
var SENTENCE={0:"Verified: every signature, proof and hash in this bundle checks out.",1:"Refused: this file is not a valid bundle.",2:"Refused: this bundle does not verify. Something in it was changed or does not match its signatures.",3:"Refused: this file is larger than 5 MiB.",4:"Refused: the checker stopped before it could finish."};
var LABEL={records:"Records",checkpoints:"Signed checkpoints",receipts:"Receipts",consistency:"Consistency proofs",witnesses:"Witness statements claimed by the bundle (not checked against your keys)",witnesses_pinned:"Statements from your pinned witnesses",witnesses_unknown:"Other statements listed",signatures:"Signatures"};
var res=document.getElementById("result"),verdict=document.getElementById("verdict"),counts=document.getElementById("counts"),input=document.getElementById("file"),pinInput=document.getElementById("pin"),pinsInput=document.getElementById("pins"),key=document.getElementById("key");
var ready=null;
function load(){
  if(ready)return ready;
  var bin=atob(WASM_B64),b=new Uint8Array(bin.length);
  for(var i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);
  ready=WebAssembly.instantiate(b,{}).then(function(r){return r.instance.exports;});
  return ready;
}
function show(code,json){
  res.setAttribute("data-code",String(code));
  verdict.textContent=SENTENCE[code]||SENTENCE[4];
  counts.textContent="";counts.hidden=true;key.textContent="";key.hidden=true;
  if(code===0&&json){
    key.textContent=json.pinned?("Signed by the expected log key "+json.log_fingerprint+"."):("Signed by log key "+json.log_fingerprint+". Not pinned: compare it with the key you expect.");
    if(json.witnesses_pinned===undefined)key.textContent+=" Witnesses not checked: no witness pin file.";
    key.hidden=false;
    Object.keys(LABEL).forEach(function(k){
      if(json[k]===undefined)return;
      var dt=document.createElement("dt"),dd=document.createElement("dd");
      dt.textContent=LABEL[k];dd.textContent=String(json[k]);counts.appendChild(dt);counts.appendChild(dd);
    });
    counts.hidden=false;
  }
}
function check(bytes,pins){
  return load().then(function(x){
    var pin=new TextEncoder().encode(pinInput.value.trim());
    if(pin.length>64){show(1,null);return;}
    if(bytes.length>5242880){show(3,null);return;}
    if(pins&&pins.length>262144){show(1,null);return;}
    if(pins&&pin.length===0){show(1,null);verdict.textContent="Refused: a witness pin file needs the expected log key as well.";return;}
    var p=x.input_reserve(bytes.length);
    if(p===0){show(3,null);return;}
    new Uint8Array(x.memory.buffer,p,bytes.length).set(bytes);
    var code;
    if(pin.length>0){
      var q=x.pin_reserve(pin.length);
      new Uint8Array(x.memory.buffer,q,pin.length).set(pin);
      if(pins){
        var w=x.pins_reserve(pins.length);
        new Uint8Array(x.memory.buffer,w,pins.length).set(pins);
        code=x.verify_witnessed();
      }else code=x.verify_pinned();
    }else code=x.verify();
    var out=new Uint8Array(x.memory.buffer,x.output_ptr(),x.output_len());
    var json=null;try{json=JSON.parse(new TextDecoder().decode(out));}catch(e){}
    show(code,json);
  });
}
var latest=0;
function run(){
  var f=input.files&&input.files[0];if(!f)return;
  var mine=++latest;
  verdict.textContent="Checking...";res.setAttribute("data-code","");counts.hidden=true;key.hidden=true;
  var pf=pinsInput.files&&pinsInput.files[0];
  if(pf&&pf.size>262144){show(1,null);return;}
  Promise.all([f.arrayBuffer(),pf?pf.arrayBuffer():null]).then(function(r){
    if(mine!==latest)return;
    return check(new Uint8Array(r[0]),r[1]&&new Uint8Array(r[1]));
  }).catch(function(){if(mine!==latest)return;show(4,null);});
}
input.addEventListener("change",run);
pinInput.addEventListener("input",run);
pinsInput.addEventListener("change",run);
})();
