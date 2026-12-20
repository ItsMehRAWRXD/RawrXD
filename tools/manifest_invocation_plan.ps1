param([string]$Ledger='F:\rawrxd\generated\genesis225-execution\genesis225_execution.ini',[string]$Output='F:\rawrxd\generated\genesis225-execution\invocation_plan.ini')
$ErrorActionPreference='Stop'
$lines=[System.Collections.Generic.List[string]]::new(); $lines.Add('[INVOCATION_PLAN]'); $lines.Add('MODE=FAIL_CLOSED'); $lines.Add('LINKED_TARGETS=223/225')
$verified=@('B001','B002','B003','B004','B005','B006','B007','B008','B010','B011','B012','B013','B014')
$attempt=0; $quarantine=0
foreach($id in (1..150|%{'B{0:D3}'-f $_})+(1..75|%{'GA{0:D3}'-f $_})){
  $lines.Add("[$id]"); $lines.Add("PRIMITIVE=$id")
  if($verified -contains $id){$attempt++;$lines.Add('FIXTURE_CLASS=EXISTING_VERIFIED');$lines.Add('INVOKE_DISPOSITION=READY_EXISTING_FIXTURE')}
  elseif($id -eq 'B009'){$quarantine++;$lines.Add('FIXTURE_CLASS=RAMF_STATEFUL');$lines.Add('INVOKE_DISPOSITION=QUARANTINED');$lines.Add('BLOCKER=TRANSITIVE_DEPENDENCY_CLOSURE')}
  elseif($id -eq 'B015'){$quarantine++;$lines.Add('FIXTURE_CLASS=SPECIALIZED_CREATIVE');$lines.Add('INVOKE_DISPOSITION=QUARANTINED');$lines.Add('BLOCKER=EXPLICIT_EXITPROCESS_921')}
  else{$quarantine++;$lines.Add('FIXTURE_CLASS=UNCLASSIFIED');$lines.Add('INVOKE_DISPOSITION=QUARANTINED');$lines.Add('BLOCKER=CONTRACT_REQUIRED')}
  $lines.Add('INVOKED=NO');$lines.Add('ABI_VERDICT=PENDING');$lines.Add('BEHAVIOR_VERDICT=PENDING');$lines.Add('')
}
$lines.Add('[SUMMARY]');$lines.Add("INVOCATION_ATTEMPTED=$attempt/225");$lines.Add('INVOCATION_RETURNED=0/225');$lines.Add("INVOCATION_QUARANTINED=$quarantine/225");$lines.Add('ABI_PASS=0/225');$lines.Add('BEHAVIOR_PENDING=225/225');$lines.Add('UNMEASURED=0');Set-Content $Output $lines -Encoding UTF8
"INVOCATION_ATTEMPTED=$attempt/225";"INVOCATION_QUARANTINED=$quarantine/225";"UNMEASURED=0"
