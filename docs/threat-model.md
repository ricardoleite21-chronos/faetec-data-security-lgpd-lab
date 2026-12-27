# Arquitetura, modelo de ameaças e limites

## Escopo

Uma instituição hipotética necessita acompanhar matrículas, frequência e alunos que precisam de apoio. Os dados simulados são criados deterministicamente (semente 27122026); os segredos são aleatórios. Não importar CSVs reais. Não tratar categorias de saúde, menores ou informações sensíveis reais.

## Ativos e fronteiras

- Identificação e contatos fictícios: tabela students, acesso mínimo.
- Frequência: dado individual simulado, disponibilizado em faixa e token.
- Indicador de apoio: proxy **simulado** de dado potencialmente sensível; jamais retornado pela API.
- Registro de incidentes: categorias enumeradas, sem descrição livre.
- Credenciais e segredos locais: separados do repositório; proteção por permissões locais.
- Trilha: contém somente IDs de evento, ator de laboratório, perfil, decisão e alvo categórico.

Cliente HTTP → autenticação → RBAC + finalidade → serviço Python → banco. Acesso direto ao banco por administrador do SO está fora do controle da API. O banco PostgreSQL opcional usa um usuário de aplicação, não RBAC/RLS nativo. O dashboard opcional consome a mesma API e não consulta diretamente a base.

## Tríade CIA

| Propriedade | Controle demonstrado | Limitação |
|---|---|---|
| Confidencialidade | Projeção por papel, mascaramento, pseudônimo HMAC, supressão primária e complementar, total oculto | Não criptografa a base; HMAC não impede reidentificação por outros atributos |
| Integridade | Checks SQL, transações, auditoria encadeada HMAC e testes de manipulação | Um invasor com chave compromete a prova; checkpoint autenticado em arquivo separado protege até seu ponto, não substitui armazenamento imutável |
| Disponibilidade | Backup/restore em cópia, validação de contagens e cadeia | Mede exercício local, não recuperação de serviço produtivo |

## Ameaças e respostas

| Ameaça | Medida | Cenário de validação |
|---|---|---|
| Elevação de privilégio | Identidade vem das credenciais, não de seletor de função | Analyst tenta ler contato e recebe 403 |
| Injeção SQL | Parâmetros vinculados | ID com caracteres de consulta não obtém registros |
| Exposição no log | Não registrar valores de identificação, senha ou texto arbitrário | Verificar ausência dos contatos fictícios na trilha |
| Alteração/exclusão intermediária | HMAC com sequência e hash anterior, serialização transacional | Alterar/excluir evento intermediário e simular truncamento antes do último checkpoint |
| Engenharia social | Exercício de mesa: verificar solicitante por canal previamente autorizado, nunca enviar dados em links desconhecidos | Registro de incidente fictício phishing |
| Inferência direta por total | Suprimir grupos pequenos e complementar; ocultar total e linhas dos mesmos grupos | Exercício de 24 registros e comparação SQL/API |
| Perda de base | Backup para destino novo, restauração e contagens | Executar backup-drill |
| Reutilização de credencial | Senhas aleatórias locais, hash com sal | Testar credenciais inválidas, ausentes e malformadas; auditoria sem valores brutos |
| Cross-site | sem CORS, POST JSON e rejeição de Sec-Fetch-Site cross-site, formulários com token CSRF por identidade e validade, cabeçalhos CSP/cache | Testar configuração local; não é CSRF abrangente de produção |

## Fora de escopo

Internet pública, defesa anti-DDoS, rate limiting, MFA, segregação física, assentamento da auditoria em cofre externo imutável, anonimização formal, gestão centralizada de segredos, direitos completos do titular, proteção de menores, certificação, avaliação legal de bases jurídicas. Não exponha servidor por túnel nem publique `.runtime`.
