# Troubleshooting do lab

## TS-001 — Agente "Active" que parou de se autenticar (Duplicate agent name)

**Data:** 2026-11-23 · **Ativo:** linux-endpoint · **Impacto:** o agente deixou de enviar eventos e de receber a configuração centralizada (`agent.conf`)

### Sintomas
- O `agent.conf` foi validado no manager (`verify-agent-conf: OK`), mas o agente não lia o log da API.
- A pasta `/var/ossec/etc/shared/` do agente não tinha `merged.mg`, ou seja, nunca recebeu configuração.
- O log do agente repetia: `ERROR: Duplicate agent name: linux-endpoint`.

### Linha do tempo (UTC)
| Hora | Evento | Evidência |
|---|---|---|
| ~16:16 | Agente 002 perde a conexão depois de um restart | `agent_control -i 002` → Disconnected, último keep alive 16:16 |
| ~16:26 | Cadastro 002 removido no manager | `manage_agents -r 002` |
| 16:27:03 | O agente se cadastra sozinho como 003 e conecta | `Valid key received` / `Connected to the server` |
| ~16:27:3x | Uma ação de correção esvazia o `client.keys`, **apagando a chave válida do 003** | `client.keys` com 0 bytes e mtime 16:27 |
| 16:28+ | O manager recusa o novo cadastro | `wazuh-authd: Agent '003' has not been disconnected long enough to be replaced` |

### Causa raiz
1. Sem chave válida, o agente tenta se cadastrar de novo com o mesmo nome. O manager bloqueia a troca de um agente que esteve conectado há pouco tempo (proteção do `wazuh-authd`).
2. Fator agravante: o PID 1 do container era o `tail`, que não recolhe processos filhos. Cada restart deixava processos **zumbis** (`<defunct>`).

### Correção
- Removido apenas o cadastro bloqueante (003) **sem mexer na chave do agente**. O agente se recadastrou sozinho como 004.
- `init: true` no `docker-compose.yml` (tini como PID 1) → 0 processos zumbis.
- Volume `endpoint-ossec-etc` para manter a chave entre recriações do container.

### Lições
- **Uma correção pode destruir a evidência boa:** ler o log logo depois de cada ação.
- **A linha do tempo com horário, cruzando os logs do agente e do manager, revelou a causa.**
- Status como `Active` e `Pending` são uma foto de um instante; o log mostra o histórico.

## TS-002 — Regra de frequência que nunca disparava (same_field com campo estático)

**Sintoma:** a regra 100121 (enumeração) não disparava; os eventos caíam só na regra base 100104 (`firedtimes` 1, 2, 3).
**Causa raiz:** `<same_field>` só funciona com campos **dinâmicos**. O campo `user` do JSON é mapeado pelo Wazuh para o campo **estático** `dstuser`, então `<same_field>dstuser</same_field>` nunca casava.
**Correção:** trocado por `<same_user />`, a opção própria para campos estáticos. Na regra de força bruta, `same_field src_ip` funciona porque `src_ip` (com sublinhado) é um campo dinâmico, diferente do campo estático `srcip`.
**Lição:** antes de escrever uma regra de correlação, verificar na Phase 2 do `wazuh-logtest` se cada campo é estático ou dinâmico.

## TS-003 — VM travada após restaurar "estado salvo" no meio de um reinício

**Data:** 2026-11-26 · **Ativo:** WinSrv-DC01 (VirtualBox, com Hyper-V/WSL2 no host)
**Sintoma:** a VM ficou em "Restarting" por mais de 17 minutos depois de restaurar um estado salvo. Em seguida, o processo `VirtualBoxVM.exe` travou (erro de acesso à memória) e apareceu a tela do iPXE.
**Diagnóstico:** CPU da VM **fixa em 16–17%** no host. Com 2 vCPUs num host de 12 threads, 2/12 = 16,7%: as duas vCPUs estavam presas em 100% (laço travado), e não processando. Trabalho real faz o uso de CPU oscilar.
**Causa raiz:** o estado foi salvo durante o reinício que vem depois da promoção do AD. Ao restaurar, o relógio e o estado da VM ficaram inconsistentes.
**Correção:** reinício limpo da VM (`startvm` depois do estado *aborted*). O AD subiu íntegro (NTDS, DNS e Netlogon *Running*).
**Lições:**
- Nunca salvar o estado durante boot ou reinício. Para pausar, deixar a VM ligada.
- Snapshots só com a VM desligada (**a frio**).
- CPU fixa num valor "redondo" indica laço travado, e não carga real.

## TS-004 — Controlador de domínio sem resolver nomes da internet

**Data:** 2026-11-27 · **Ativo:** DC01
**Sintoma:** `The remote name could not be resolved: 'packages.wazuh.com'` ao baixar o agente Wazuh.
**Diagnóstico:** internet por IP funcionando (`Test-NetConnection 1.1.1.1 -Port 443` = True). A resolução falhava pelo DNS do próprio DC e funcionava direto no DNS público (`Resolve-DnsName -Server 1.1.1.1`).
**Causa raiz:** depois da promoção a DC, o servidor passou a usar o próprio DNS (`127.0.0.1`), que não tinha **encaminhadores** para nomes externos.
**Correção:** `Add-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8`, a configuração padrão de um DC em produção.
**Lição:** separar as camadas no diagnóstico (rede por IP → DNS → aplicação) antes de corrigir.

## TS-005 — Regra de FIM que nunca disparava (campo do alerta × campo decodificado)

**Data:** 2026-12-02 · **Ativo:** DC01
**Sintoma:** os eventos do FIM chegavam (553/554), mas as regras 100210–100212 nunca disparavam.
**Causa raiz:** a regra usava `<field name="syscheck.path">`, que é o nome do campo **no alerta**. A regra é avaliada sobre o campo **decodificado** do FIM, que se chama `file` (o equivalente de `syscheck.path` no alerta).
**Correção:** `<field name="file">` e `$(file)` nas descrições.
**Lição:** o nome que aparece no dashboard nem sempre é o nome que a regra enxerga. Mesmo padrão do TS-002 — conferir a documentação do decoder antes de escrever a regra.
