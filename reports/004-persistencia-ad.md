# Relatório 004 — Persistência no AD: conta criada e promovida a grupo privilegiado (T1136.002 + T1098.007)

| Campo | Valor |
|---|---|
| Período | 2026-12-04 06:49 → 2026-12-10 07:21 BRT (UTC−3) |
| Ativo | DC01 (Windows Server 2022, controlador de domínio lab.local, agente 005) |
| Autor das mudanças | `LAB\Administrator` (`subjectUserName`) |
| Alertas | 60109 (nível 8) · 60159 / 60167 / 60154 / 60176 (nível 12) · **100300 (nível 14)** |
| MITRE ATT&CK | **T1136.002** Create Account: Domain Account · **T1098.007** Account Manipulation: Additional Local or Domain Groups |
| Severidade | **Crítica** — nova conta com privilégio de domínio |
| Classificação | **TP malicioso** (simulação autorizada, VM isolada) |
| Escalado para N2? | **Sim, imediatamente** |

## Resumo
Simulação de um atacante com acesso de admin criando uma conta disfarçada de conta de serviço (`svc-backup2`) e colocando-a em grupos privilegiados, para manter o acesso mesmo depois de uma troca de senha. **A detecção padrão do Wazuh já cobria cada evento isolado** (nível 12 para os 4 grupos privilegiados testados). A regra nova acrescenta a **correlação**: criação de conta seguida de promoção pelo mesmo autor em até 5 min vira um único alerta de nível 14.

## Linha do tempo (BRT)
**04/12 — medição do "antes"** (horário do evento no Windows → horário no Wazuh)
| Evento Windows | Ação | Alerta |
|---|---|---|
| 06:49:01 → 06:49:52 | **4720** conta `svc-backup2` criada | 60109, nível 8 (MITRE nativo: T1098) |
| 06:49:09 → 06:50:07 | **4728** adicionada a **Domain Admins** | 60159, nível 12 (MITRE nativo: T1484) |
| 07:01:17 → 07:01:35 | **4756** adicionada a **Enterprise Admins** | 60167, nível 12 |
| 07:01:40 → 07:01:57 | **4732** adicionada a **Administrators** | 60154, nível 12 |
| 07:01:50 → 07:02:08 | **4732** adicionada a **Backup Operators** | 60176, nível 12 |

**10/12 — validação da regra 100300** (horários do Wazuh)
| Horário | Ação | Alerta |
|---|---|---|
| 07:12:15 | Teste A: conta `svc-backup3` criada (4720 + 4722) | 60109 ×2 |
| 07:12:29 | `svc-backup3` adicionada a **Domain Admins** | **100300, nível 14** ✅ (no lugar do 60159) |
| 07:15:04 | Teste B: conta `svc-teste4` criada | 60109 ×2 |
| 07:21:10 | `svc-teste4` adicionada a **Backup Operators**, ~6 min depois | 60176, nível 12 — **sem 100300** ✅ (fora da janela) |

## Evidências
- `Get-WinEvent` na VM: 4720 às 06:49:01 e 4728 às 06:49:09 de 04/12, batendo com `data.win.system.systemTime` (`09:49:01Z`).
- Alerta 60159: `subjectUserName: Administrator`, `targetUserName: Domain Admins`, `memberName: CN=svc-backup2,CN=Users,DC=lab,DC=local`.
- Regra nativa 60159: detecta pelo SID do grupo (`targetSid` terminado em `-512`), e não pelo nome — continua funcionando se o grupo for renomeado ou se o Windows estiver em outro idioma.

## Análise
- **Padrão de persistência:** uma conta nova com nome de conta de serviço, promovida minutos depois, sobrevive à troca da senha da conta comprometida original.
- **Desta vez a detecção padrão funcionou.** O ganho da regra nova não é visibilidade, e sim **contexto**: dois alertas soltos (8 e 12) viram um incidente de nível 14.
- **Mapeamento MITRE:** o Wazuh mapeia o 4720 como T1098 e o 4728 como T1484. A regra 100300 usa o mapeamento mais preciso: T1136.002 e T1098.007.
- **Um evento gera um único alerta:** quando a 100300 dispara, ela aparece **no lugar** do 60159.
- **Cada conta gera dois 60109:** o 4720 (criada) e o 4722 (habilitada).
- **Latência de ingestão:** ~51 s nos primeiros eventos depois do boot e ~18 s em seguida. A linha do tempo usa o horário do evento (`systemTime`), não o do processamento.

## Decisão
**Escalar imediatamente.** Uma conta nova em Domain Admins / Enterprise Admins dá controle total do domínio e da floresta.

## Escalonamento
- **Para:** N2 / Resposta a Incidentes
- **Ação recomendada:** confirmar se existe mudança aprovada; se não existir, desabilitar as contas novas (`svc-backup2/3`, `svc-teste4`), tirá-las dos grupos privilegiados, investigar como a conta `Administrator` foi usada (origem do logon) e revisar as demais mudanças feitas por esse autor no período.
- **Evidências anexadas:** alertas 60109, 60159, 60167, 60154, 60176, 100300.

## Detecção e lições
- **Regra:** `detections/windows_ad_rules.xml` — 100300 (`if_sid` 60154/60159/60167/60176 + `if_matched_sid` 60109 + `same_field win.eventdata.subjectUserName`, `timeframe` 300). Modelo: a regra oficial 40112. Caso de uso: [UC-003](../docs/use-cases/UC-003-persistencia-ad.md).
- **Antes → depois:** 60109 (8) + 60159 (12) separados → **100300 nível 14**, 14 s após a criação da conta. O teste negativo (6 min) não gerou alerta.
- **Limitação:** a regra compara o **autor**, não a conta. O 4720 traz o nome (`svc-backup3`), e o 4728 traz o DN (`CN=svc-backup3,...`). Um admin que crie uma conta e promova **outra** em 5 min também dispara a regra.
- **Lições:** nem todo caso precisa de regra nova; validar os dois lados (dispara / não dispara); questionar o mapeamento MITRE padrão.
