# Evidências de execução V1.2

Resultados gerados em 27/12/2026 exclusivamente com dados sintéticos.

- test-results.txt: 66 testes aprovados, incluindo PostgreSQL local.
- coverage.txt: cobertura combinada de 92%, gerada por coverage.py.
- dependency-audit.json: 16 dependências centrais Linux; nenhum aviso conhecido retornado no momento da consulta.
- disclosure-check.json: supressão primária e complementar, total ocultado e comparação SQL/API.
- v12-review.json: servidor FastAPI localhost; 40 verificações de papel, 24 requisições simultâneas, fluxos e checkpoint.
- postgres-check.json: PostgreSQL 16.2 local, sem Docker.
- streamlit-check.json: AppTest com API local; streamlit-environment.txt especifica versões instaladas.
- dashboard-preview.html: visualização estática de auditor; operational-dashboard-preview.html: prévia de privacidade com controles desativados.
- backup-drill.json: comparação integral das cinco tabelas e verificação de integridade.
- serve-smoke.json: teste HTTP real.
- migration-check.json: histórico V1.0 → V1.1.
- migration-check-v12.json: V1.1 → V1.2, chaves e contas intactas.
- demo-summary.json: cenário TestClient atualizado.
- validation.json: resumo consolidado e limitações.

IDs, hashes e tempos variam por execução. A deleção do evento foi simulada em cópia descartável. Nenhum estudante foi excluído. Nenhum resultado representa uma instituição real.
