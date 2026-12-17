
## Colinha de entrevista

**Classificação — "malicioso escala, benigno fecha"**
| Termo | A regra acertou? | Foi ataque? | Ação |
|---|---|---|---|
| TP malicioso | Sim | Sim | Escala |
| TP benigno | Sim | Não (legítimo/autorizado) | Fecha e documenta |
| FP | Não | — | Fecha + pede ajuste da regra |
| FN | Não houve alerta | Sim | Vira caso + pede regra |

**Event IDs do Windows (universais — valem em qualquer SIEM)**
- 4624 logon OK · 4625 logon falhou · 4672 logon privilegiado · 4740 conta bloqueada
- 4720 conta criada · 4722 conta habilitada · 4726 conta apagada · 4728 / 4732 / 4756 membro adicionado a grupo
- 4688 processo criado · 7045 serviço instalado · **1102 log de auditoria apagado**
- Sysmon: 1 processo · 3 conexão de rede · 11 arquivo criado

**MITRE ATT&CK (universal):** T1110 força bruta · T1078 contas válidas · T1059 linha de comando · T1566 phishing · T1136 criar conta · T1098 manipular conta · T1490 inibir recuperação · T1486 criptografia

**IDs de regra do Wazuh** (60109, 100300…) **não** são universais: consultar, não decorar.
