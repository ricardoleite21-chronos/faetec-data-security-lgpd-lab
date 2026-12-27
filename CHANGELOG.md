# Histórico de versões

## 1.2.0 — 27/12/2026

- Auditoria de autenticação malformada e catálogo, incluindo leitura no dashboard.
- Supressão primária e complementar consistente entre API, SQL e projeção; oculta total quando há grupos protegidos.
- 66 testes aprovados, incluindo PostgreSQL 16.2 local; 92% de cobertura com branches; 40 verificações de acesso e 24 requisições simultâneas.
- Streamlit validado com AppTest e servidor real; lock do núcleo e dependências diretas opcionais; pip-audit das 16 dependências centrais Linux.
- CI Linux, Windows, PostgreSQL e Streamlit; launcher Windows com modo --check. Docker e Windows ainda não executados.
- Migração V1.1 → V1.2 validada com conteúdo integral e credenciais preservados; certificado protegido idêntico.
- Política de segurança, documentação e evidências atualizadas.

## 1.1.0 — 27/12/2026

- Checkpoint autenticado e criação exclusiva em arquivo separado do banco; validação de prefixo, truncamento e adulteração.
- Rejeições de tipo de conteúdo, esquema, operação, transições e CSRF auditadas sem registrar o conteúdo bruto.
- HTTP 415 padronizado antes da validação de payload; respostas de validação não ecoam dados.
- Dashboard com formulários de operações de incidentes, solicitações fictícias de titulares e retenção dry-run, com RBAC aplicado no backend e token CSRF vinculado à identidade.
- Protocolo de direitos com decisão simulada, pseudônimo em consulta e sem alteração/exclusão de registros.
- Revisão de retenção com idade sintética determinística, aprovação/retida/encerrada e contagens, sem deleção.
- Recuperação compara conteúdo integral das cinco tabelas e PRAGMA integrity_check.
- Testes adicionais e documentação atualizada; preserva certificado protegido e ementa.
- PostgreSQL, Docker, Windows CMD e Streamlit permanecem opcionais e não executados neste ambiente; implementação e CI mantidas.

## 1.0.0

- MVP de segurança, dados educacionais sintéticos, RBAC, pseudonimização, incidentes, auditoria HMAC, dashboard e restauração.
