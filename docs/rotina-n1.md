# Rotina de turno — SOC N1

## 1. Início de turno (10 min)
- Ler a **passagem de turno**: casos abertos, escalonamentos pendentes, avisos (manutenções e mudanças aprovadas).
- **Saúde da coleta:** todos os agentes estão `Active`? (`agent_control -l` / painel de agentes). Um agente desconectado é uma lacuna de visibilidade e deve ser reportado.
- **Fila de alertas:** `rule.level >= 7`, desde o fim do turno anterior, do mais grave para o menos grave.

## 2. Triagem de cada alerta
1. **O quê, onde, quem, quando:** `rule.description`, `agent.name`, usuário, horário do evento (não o do processamento).
2. **Contexto:** é um ativo crítico (DC, servidor de arquivos)? É uma conta privilegiada? Existe chamado ou mudança aprovada? Já aconteceu antes?
3. **Correlação:** o que esse host e essa conta fizeram antes e depois (± 1 h)?
4. **Classificar:** TP malicioso / TP benigno / FP (ver a colinha abaixo).
5. **Decidir:** *suspeito → escala* · *confirmado legítimo → fecha*. Na dúvida, escala.

## 3. Escalonamento
- Usar o [modelo de relatório](../reports/TEMPLATE.md): resumo, linha do tempo, evidências, MITRE, ação recomendada.
- P1 (ransomware, admin novo no domínio, log apagado): **telefone + chamado** e seguir o playbook. Não esperar terminar a análise.

## 4. Durante e fim de turno
- Viu um FN ou um FP repetido? Abra uma **solicitação de regra** (modelo: [UC-002](use-cases/UC-002-t1490-ransomware.md)).
- **Passagem de turno:** o que ficou aberto, o que foi escalado e para quem, e lacunas encontradas.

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
