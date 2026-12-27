# Resposta a incidentes e continuidade

## Exercício de mesa defensivo

Em instituição fictícia, um operador recebe uma mensagem suspeita solicitando lista de estudantes. Não executar links, enviar dados ou realizar testes contra terceiros.

| Etapa | Ação de exercício | Evidência |
|---|---|---|
| Detectar | Classificar phishing, severidade alta (ilustrativa) | Registro open |
| Triar | Delimitar sistemas e verificar canal autorizado | Transição triaged |
| Conter | Simular bloqueio de compartilhamento e revogação da credencial em procedimento de mesa | contained |
| Resolver | Confirmar ausência de exposição no histórico autorizado, revisar controles | resolved |
| Encerrar | Documentar evidências, lições e decisão de comunicação | closed |

O código registra estados, não executa revogações reais. Em caso real, o encarregado e responsáveis de segurança avaliam natureza, risco e deveres segundo regras ANPD vigentes; não há notificação automatizada nem prazo jurídico codificado.

## Recuperação local

- Alvo didático: restaurar snapshot em destino novo e verificar consistência da base e do log.
- Execute `python -m privacy_lab backup-drill --out .runtime/drill` com o servidor parado para comparação estável. O comando preserva a origem, compara contagens e hashes de conteúdo das cinco tabelas, executa PRAGMA integrity_check e verifica cadeia usando a mesma chave local.
- O relatório inclui tempo de execução observado. Não é SLA de recuperação; snapshot local não representa RPO de produção. Se houver novos eventos concorrentes, a comparação pode falhar, corretamente, por divergência.
- Não distribuir backup, chave, hashes de senha ou credenciais.
- Para detectar deleção do último evento da cadeia, preservar periodicamente o hash/cabeça em sistema externo independente e imutável. A V1.1 permite emitir e validar um arquivo HMAC externo ao banco. Ele só protege até a sequência ancorada e não é prova WORM ou de terceiro. Transfira o checkpoint para armazenamento diferente do banco, com controle de acesso e retenção; não transfira a chave.

## PostgreSQL: procedimento não executado neste ambiente

Use somente banco de laboratório isolado. Faça backup com `pg_dump` autenticado em canal local/seguro, preferindo formato custom. Restaure com `pg_restore` em uma nova base de laboratório, nunca sobre a origem. Verifique contagens, chaves, constraints e cadeia de auditoria usando chave autorizada correspondente; documente tempo, versão e parâmetros. O teste CI cobre roundtrip, não recuperação produtiva. Encriptação, retenção, acesso e cópia fora do ambiente dependem da política aplicável.

## Checkpoint autenticado (V1.1)

    python -m privacy_lab checkpoint --out .runtime/anchors/review-001.json
    python -m privacy_lab verify --checkpoint .runtime/anchors/review-001.json

Criação exclusiva e HMAC com chave derivada separada. Verifica assinatura, sequência e hash; se o banco perdeu eventos até a última sequência ancorada, retorna falha e exit code 2. Novos eventos após checkpoint são relatados como não ancorados; emita outro arquivo e preserve o anterior. A ausência de uma âncora, a perda da chave ou o comprometimento simultâneo de banco, arquivo e chave são limites. Os testes usam cópias descartáveis.
