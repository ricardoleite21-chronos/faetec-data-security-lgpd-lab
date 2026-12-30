<div align="center">

<img src="assets/banner.svg" alt="Data Privacy & Security Command Center" width="100%">

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQL](https://img.shields.io/badge/SQL-SQLite%20%7C%20PostgreSQL-336791?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-opcional-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Data](https://img.shields.io/badge/Data-100%25%20synthetic-0F766E)](docs/data-governance.md)
[![Tests](https://img.shields.io/badge/Testes%20locais-76%20aprovados-218838)](evidence/validation-2026-12-30.txt)
[![Coverage](https://img.shields.io/badge/Cobertura%20de%20instruções-100%25-218838)](evidence/validation-2026-12-30.txt)
[![Postgres](https://img.shields.io/badge/PostgreSQL%2016.2-validado-336791?logo=postgresql)](evidence/postgres-check.json)
[![Scope](https://img.shields.io/badge/Escopo-Laborat%C3%B3rio%20educacional-64748B)](docs/threat-model.md)
[![Certificate](https://img.shields.io/badge/FAETEC-160%20horas-1D4ED8)](certificates/README.md)

**Versão 1.2.0 — Projeto autoral de Ricardo Oliveira Junqueira Leite**

Segurança da Informação e LGPD • Engenharia de Dados • Data Governance • Educação

</div>

## 1. Visão geral

Como uma instituição de ensino pode usar dados para planejamento e qualidade educacional, reduzindo exposição, acessos indevidos e riscos operacionais? O **Data Privacy & Security Command Center** transforma essa questão em um laboratório executável. Demonstra autorização por papel e finalidade, minimização, pseudonimização, mascaramento, evidências de auditoria e ciclo de resposta a incidentes.

O cenário é inteiramente fictício: 240 registros sintéticos, cinco cursos, frequências simuladas e contatos sob o domínio reservado `example.invalid`. Nenhum dado da YDUQS, de alunos reais ou de outras instituições é usado.

A implementação é independente; não foi fornecida pela FAETEC, não atesta conformidade jurídica e não constitui uma plataforma de produção.

### Formação de referência

| Informação | Detalhe |
|---|---|
| Instituição | Fundação de Apoio à Escola Técnica — FAETEC, Governo do Estado do Rio de Janeiro |
| Curso | Segurança da Informação e LGPD |
| Natureza | Formação Inicial e Continuada (FIC) / qualificação profissional |
| Modalidade | EaD |
| Carga horária | 160 horas |
| Período | 03/08/2026 a 17/12/2026 |
| Fonte curricular | [Edital 2026.2–19, Anexo III, p. 14](https://ead.faetec.rj.gov.br/docs/Minuta_Edital_FIC_Distancia_16_06_2026_DAIE_ASSCOM_Divulga%C3%A7%C3%A3o.pdf#page=14) |
| Evidência | [Certificado — cópia pública protegida](certificates/faetec-seguranca-informacao-lgpd-consulta.pdf) |

A ementa está disponível no edital. A distribuição das 20 semanas e os exercícios originais do AVA não foram disponibilizados; a trilha, o caso e os exercícios deste repositório são **propostas autorais**, e não reprodução de aulas ou de um projeto oficial.

## 2. Arquitetura e controles

```mermaid
flowchart LR
    A[Perfis com credenciais locais] --> B[FastAPI / autenticação]
    B --> C{RBAC + finalidade}
    C -->|Autorizado| D[Serviços do laboratório]
    C -->|Negado| E[Auditoria]
    D --> F[(SQLite por padrão / PostgreSQL opcional)]
    D --> G[Dashboard / projeção minimizada]
    D --> E[Auditoria HMAC]
    E --> F
    F --> H[Backup e verificação de restauração]
    G --> I[Streamlit opcional]
```

| Perfil | Métricas | Registros pseudonimizados | Atendimento individual | Incidentes | Auditoria |
|---|---|---|---|---|---|
| analyst | ✓ | ✓ | — | — | — |
| operator | ✓ | — | nome fictício + e-mail mascarado, finalidade suporte | leitura e gestão | — |
| privacy | ✓ | ✓ | acesso simulado por finalidade permitida | leitura e gestão | ✓ |
| auditor | ✓ | — | — | somente leitura | ✓ |

Operação de titulares: operator registra, privacy decide, auditor consulta. Retenção: privacy simula/decide, auditor consulta; analyst não acessa esses registros. Nenhuma operação exclui dados.

- Credenciais geradas localmente, com sal aleatório e PBKDF2; sem senha padrão.
- Tokens determinísticos por HMAC e chave privada; não são anonimização definitiva.
- Consultas SQL parametrizadas e projeções explícitas; agregados e projeção individual compartilham supressão primária (<5) e complementar; o total é ocultado quando há supressão.
- Auditoria encadeada por HMAC, inclusive credenciais malformadas, leituras do catálogo, negações e rejeições; checkpoint autenticado separado detecta truncamento até o último checkpoint preservado.
- Incidentes controlados por máquina de estados e categorias fechadas, com formulários no dashboard e proteção CSRF. Solicitações de titular simuladas e retenção dry-run, com decisão e encerramento sem alterar ou eliminar registros.
- Exercício de backup/restauração medido localmente: contagens, comparação de conteúdo das cinco tabelas, integridade SQLite e cadeia HMAC.

## 3. Mapeamento com os sete eixos oficiais

| Eixo (paráfrase da ementa) | Implementação autoral | Evidência |
|---|---|---|
| 1. Fundamentos da segurança | Tríade CIA, inventário, fronteiras de confiança, acesso por perfil | [Arquitetura e ameaças](docs/threat-model.md) |
| 2. Gestão de riscos | Matriz 5×5, controles e responsáveis fictícios | [Matriz de riscos](docs/risk-register.md) |
| 3. Ameaças, vulnerabilidades, engenharia social | Cenários de acesso impróprio e phishing defensivo | [Cenários](docs/exercises.md) |
| 4. Boas práticas | Hash de senhas, SQL parametrizado, HMAC, testes e menor privilégio | [Testes](evidence/test-results.txt) |
| 5. Fundamentos da LGPD | Inventário, finalidade, minimização, direitos e retenção procedimental | [Governança](docs/data-governance.md) |
| 6. Aplicação da LGPD à segurança | Acesso condicionado, mascaramento, controle de exportação e auditoria | [API](docs/api.md) |
| 7. Incidentes e continuidade | Máquina de estados, exercício de restauração e verificação | [Continuidade](docs/continuity.md) |

## 4. Executar localmente

> Veja o [CHANGELOG](CHANGELOG.md). Se já usou a V1.0 ou V1.1, preserve o runtime e backup, extraia a V1.2 em uma pasta separada. Para laboratório novo, inicialize do zero. Para reaproveitar dados fictícios, copie a pasta .runtime completa (incluindo chave e contas) para a V1.2; load() preserva os registros antigos. As migrações V1.0 → V1.1 e V1.1 → V1.2 foram verificadas. Não sobrescreva chaves nem execute init novamente.

**Pré-requisito:** Python 3.12 recomendado. O fluxo portátil não precisa de Docker nem PostgreSQL.

### Windows (PowerShell)

Abra a pasta extraída e dê dois cliques em **ABRIR LABORATORIO.cmd**, ou execute manualmente os comandos a seguir. O iniciador Windows não foi executado no ambiente Linux de validação:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m privacy_lab init
.\.venv\Scripts\python.exe -m privacy_lab serve
```

### Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m privacy_lab init
python -m privacy_lab serve
```

Na primeira inicialização, guarde as quatro senhas fictícias exibidas **somente no seu terminal**. O arquivo `.runtime/accounts.json` guarda apenas os hashes com sal, e `.runtime/secret.key` guarda a chave local. Não publique nem distribua esses arquivos. Não execute `init` novamente sobre a mesma base.

Abra **http://127.0.0.1:8000**. O navegador solicitará usuário e senha; teste primeiro `analyst`, depois `auditor` usando uma janela privada para mudar a credencial HTTP Basic. Use somente em localhost. O HTTP Basic sobre HTTP local serve para exercício; uma implantação real exigiria TLS, SSO/IAM, gestão de segredos, isolamento, autorização no banco e limites de acesso.

**Dashboard alternativo Streamlit (opcional):** com a API rodando, em outro terminal:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-streamlit.txt
.\.venv\Scripts\python.exe -m streamlit run streamlit_app.py --server.address 127.0.0.1
```

O dashboard principal FastAPI é o caminho validado. A interface Streamlit alternativa também foi executada com AppTest e backend FastAPI local, com quatro métricas, dois quadros de dados e nenhuma exceção. A aplicação não depende dela.

### PostgreSQL (opcional)

O adaptador utiliza a mesma API e SQL parametrizado, via Psycopg. A configuração Docker é opcional. Use uma base nova e exclusiva para o laboratório, defina a senha no ambiente local (`.env` ignorado pelo Git) e selecione outro diretório de runtime.

```powershell
$env:POSTGRES_PASSWORD = "<senha local forte, sem publicar>"
docker compose up -d postgres
.\.venv\Scripts\python.exe -m pip install -r requirements-postgres.txt
$env:DATABASE_URL = "postgresql://privacy_lab:<senha-codificada-na-URL>@127.0.0.1:5433/privacy_lab"
$env:LAB_DIR = ".runtime-pg"
.\.venv\Scripts\python.exe -m privacy_lab init
.\.venv\Scripts\python.exe -m privacy_lab serve
```

No Bash, use `export` para as variáveis e `python` do venv. Não armazene senha na linha de comando em ambientes compartilhados; a URL usa percent encoding para caracteres especiais. PostgreSQL 16.2 foi executado em processo local isolado, sem Docker; a CI inclui outra integração em serviço isolado e a [documentação de continuidade](docs/continuity.md) descreve o procedimento de backup. Adapte antes de implementar.

## 5. Demonstração reproduzível e validação

```bash
python -m unittest discover -s tests -v
python -m privacy_lab scenario
python -m privacy_lab checkpoint --out .runtime/anchors/review-001.json
python -m privacy_lab verify --checkpoint .runtime/anchors/review-001.json
python -m privacy_lab backup-drill --out .runtime/drill
```

O cenário simula acesso autorizado/negado, incidente, triagem, contenção, resolução, encerramento, solicitação de titular e revisão de retenção sem exclusão. O checkpoint não pode ser sobrescrito: escolha um novo nome em cada emissão e preserve-o em armazenamento separado do banco. A restauração não sobrescreve a base de origem. Execute o cenário uma vez por demonstração ou espere registros adicionais.

| Validação | Resultado |
|---|---|
| Testes locais em Python 3.12 | **76 aprovados (sem skip, incluindo PostgreSQL)** |
| Cobertura de linhas e branches | **100% das instruções (612/612); 87,84% dos branches (195/222); 96,76% combinados** (coverage.py, backend/CLI) |
| Auditoria de dependências | 16 dependências centrais Linux verificadas com pip-audit; nenhum aviso conhecido na consulta |
| Supressão complementar | 24 estudantes fictícios: 1 grupo primário + 1 complementar, 15 linhas divulgáveis e total protegido |
| Matriz HTTP de acesso | **40/40 verificações** |
| Requisições simultâneas | **24/24** |
| Fluxos e retenção | 1 incidente, 1 pedido de titular e 1 revisão de retenção encerrados; 109 candidatos simulados, 240 registros preservados |
| Checkpoint e restauração | truncamento detectado; conteúdo das cinco tabelas idêntico |
| Integração PostgreSQL | **Aprovada em PostgreSQL 16.2** (processo local isolado, sem Docker) |
| Dashboard e API FastAPI | testes HTTP integrados, formulários, CSRF, servidor localhost e controles por perfil |
| Pipeline GitHub Actions | quatro jobs restaurados (Linux/QA, Windows, PostgreSQL, Streamlit); gate de 100% das instruções no job PostgreSQL; execução remota pendente |
| Streamlit | AppTest com servidor FastAPI local: 4 métricas, 2 quadros, 0 exceções |
| Docker e iniciador Windows | configuração/launcher verificados estaticamente; não executados neste ambiente |

- [Saída dos testes ](evidence/test-results.txt)
- [Resultado do cenário e recuperação](evidence/demo-summary.json)
- [Prévia estática do dashboard](evidence/dashboard-preview.html)
- [Evidência de restauração](evidence/backup-drill.json)
- [Smoke test do servidor localhost](evidence/serve-smoke.json)
- [Evidência V1.2: UI, auditoria, titulares, retenção e checkpoint](evidence/v12-review.json)
- [Supressão e equivalência SQL/API](evidence/disclosure-check.json)
- [Cobertura histórica de testes](evidence/coverage.txt)
- [Validação de 30/12/2026: 76 testes, PostgreSQL e Streamlit](evidence/validation-2026-12-30.txt)
- [Auditoria de dependências centrais](evidence/dependency-audit.json)
- [Integração PostgreSQL](evidence/postgres-check.json) e [Streamlit](evidence/streamlit-check.json)
- [Prévia estática da interface operacional](evidence/operational-dashboard-preview.html)
- [Migração validada V1.0 → V1.1](evidence/migration-check.json) e [V1.1 → V1.2](evidence/migration-check-v12.json)
- [Exercícios práticos autorais](docs/exercises.md)

### Verificação adicional de qualidade

```bash
python -m pip install -r requirements-qa.txt
python -m coverage run -m unittest discover -s tests -v
python -m coverage report --fail-under=85
python -m pip_audit -r requirements-lock.txt --no-deps --disable-pip
python -m tests.demo_v12 /tmp/faetec-evidence
```

Os comandos de QA não usam dados reais; para Windows escolha uma pasta temporária acessível em vez de /tmp. O teste PostgreSQL só executa com LAB_TEST_DATABASE_URL apontando para uma base descartável vazia. O lock fixa versões do núcleo; as opções PostgreSQL/Streamlit fixam versões diretas e dependências adicionais são resolvidas pelo pip. Consulte [SECURITY.md](SECURITY.md) e [limites de reprodução](docs/quality.md).

## 6. Estrutura

```
privacy_lab/         # Backend, CLI, armazenamento e dashboard
tests/               # Testes automatizados (incl. integração PostgreSQL opcional)
sql/                 # Consultas de análise
docs/                # Ementa, arquitetura, governança, riscos, API, incidentes
certificates/        # Cópia protegida do certificado
evidence/            # Relatórios reais de execução, sem segredos
assets/              # Banner SVG autoral
streamlit_app.py     # Interface alternativa
compose.yaml         # Banco PostgreSQL opcional
.github/workflows/   # CI de testes e integração
```

## 7. Limites e próximos passos

Protótipo educacional, não LGPD-by-compliance. As medidas técnicas não substituem base legal, análise de necessidade/proporcionalidade, RIPD quando cabível, assessoria jurídica, governança, contratos ou resposta regulatória. Solicitações de titular e retenção são fluxos de simulação registrados e revisados; não realizam atendimento legal, alteração ou exclusão de dados. O limiar de retenção é ilustrativo, não prazo legal. A pseudonimização continua sendo tratamento de dados pessoais. A supressão impede a reconstrução direta do grupo oculto por subtração nesta saída, mas não impede inferência por histórico, fontes auxiliares, atributos individuais ou acesso privilegiado ao banco. As pontuações de riscos são hipotéticas.

Para produção: autorização no banco/infraestrutura, SSO com MFA, TLS, cofre e rotação de chaves, trilhas de auditoria e checkpoints em armazenamento externo imutável, proteção contra tentativas de autenticação, segregação de funções, gestão de vulnerabilidades, testes de carga, avaliação jurídica e exercícios de desastre.

[Metadados para GitHub e LinkedIn](docs/github-linkedin.md).

**Portfólio:** [GitHub](https://github.com/ricardoleite21-chronos) · [LinkedIn](https://www.linkedin.com/in/ricardo-oliveira-junqueira-leite/) · [Currículo Lattes](https://lattes.cnpq.br/6636441610993565)

> Nome e certificado são evidências da formação do titular. O código, os cenários e a documentação do laboratório são independentes; as marcas institucionais pertencem aos respectivos titulares. A licença pública de reutilização do código será definida pelo titular; nenhum direito sobre o certificado é concedido.
