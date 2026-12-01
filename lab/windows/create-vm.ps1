# Criação da VM WinSrv-DC01 (Windows Server 2022 Evaluation) — rodar no PowerShell do HOST
# Rede 1: host-only (lab, 192.168.56.0/24) · Rede 2: NAT (internet temporária, desligada antes de ataques)
$vbox  = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vm    = "WinSrv-DC01"
$iso   = "$env:USERPROFILE\Downloads\SERVER_EVAL_x64FRE_en-us.iso"
$disco = "$env:USERPROFILE\VirtualBox VMs\$vm\$vm.vdi"

& $vbox createvm --name $vm --ostype "Windows2022_64" --register
& $vbox modifyvm $vm --memory 4096 --cpus 2 --vram 128 --graphicscontroller vboxsvga `
    --nic1 hostonly --hostonlyadapter1 "VirtualBox Host-Only Ethernet Adapter" --nic2 nat
& $vbox createmedium disk --filename $disco --size 61440 --format VDI
& $vbox storagectl $vm --name "SATA" --add sata --controller IntelAhci
& $vbox storageattach $vm --storagectl "SATA" --port 0 --device 0 --type hdd --medium $disco
& $vbox storageattach $vm --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $iso
& $vbox startvm $vm

# Configuração dentro da VM (PowerShell Admin), na ordem usada no lab:
#   Rename-NetAdapter (LAB / INTERNET) · IP fixo 192.168.56.10/24 na LAB (sem gateway)
#   Set-TimeZone "E. South America Standard Time" · slmgr /ato · Rename-Computer DC01
#   Install-WindowsFeature AD-Domain-Services · Install-ADDSForest lab.local
#   Add-DnsServerForwarder 1.1.1.1, 8.8.8.8 · Sysmon (config SwiftOnSecurity) · ScriptBlockLogging (4104)
#   Agente Wazuh 4.14.10 → manager 192.168.56.1
