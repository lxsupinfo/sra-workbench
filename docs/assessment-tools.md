# Assessment tools

The workbench matches tool inputs to the verified numeric Confluence project page ID before collecting them. It reports each tool's result and the number of reportable records. A failed tool stays visible while the NIST draft and other tool stages continue. Tool notes are attached to the report separately from implementation evidence. The workbench only reads CISO Assistant and Guardian records. Formal risk decisions follow your organisation's workflow.

## Project mapping

Create `private/projects.json` in the local Compose directory. Set the IDs for the tools in scope. These are sample IDs.

```json
{
  "123456789": {
    "ciso_assessment": "1a0e43ea-615a-4cfa-98df-219b9fa27e83",
    "guardian_project": "example-guardian-project",
    "well_architected": "security",
    "threat_designer": "native",
    "decision_controls": ["AU-6", "SC-28"],
    "evidence_pages": {
      "123456790": {"kind": "test", "phase": "target", "environment": "pre-production"},
      "123456791": {"kind": "change", "phase": "transition", "environment": "pre-production"}
    }
  }
}
```

Mount approved artifacts at `private/evidence/<Confluence-page-ID>/`. The workbench uses fixed file names and does not follow references embedded in them. Every record that enters the report must be approved for the same Confluence destination.

`evidence_pages` and `decision_controls` are optional. Mapped pages must resolve inside the approved project's Confluence tree. Discovery follows approved descendants up to three levels and reads up to eighteen pages per run, including any designated baseline. Put important evidence pages in the mapping to prioritise them. Supported evidence kinds are `document`, `architecture`, `policy`, `configuration`, `test`, `change`, and `attestation`. Phases are `current`, `target`, `transition`, and `prior`. The project page and prior baseline are supplied through the existing project form. A decision control must be in the configured NIST scope. The report highlights its findings or evidence requests ahead of a decision. Assessment scope, ratings and approval can remain pending.

The workbench verifies draft system facts and findings in separate Bedrock requests using literal quoted evidence plus surrounding text. Evidence from a target or migration phase stays scoped to that phase. Claims with insufficient or contradictory evidence become requests. An unavailable review keeps the report locally for retry. Use the local **View evidence appendix** link for control-by-control detail, tool observations and base/current comparisons. Confluence receives the decision report with links to the approved original sources.

| Tool | Setup | What the bot does |
| --- | --- | --- |
| CISO Assistant Community | Add its protected HTTPS API at `172.30.231.12:<port>/api`. Set `SRA_CISO_URL`, `SRA_CISO_TLS_NAME` and `SRA_CISO_TOKEN_FILE`. | Reads the selected risk assessment and the first page of risk scenarios. Includes only records linked to that assessment. |
| Guardian Agent | Put a company-approved HTTPS bridge in front of its loopback server at `172.30.231.13:<port>/api/v1/operations`. Set `SRA_GUARDIAN_URL`, `SRA_GUARDIAN_TLS_NAME` and `SRA_GUARDIAN_TOKEN_FILE`. Enroll a credential with `projects:read` and `security:read` bound to the selected project. | Reads the diagram revision and the first page of linked observations. |
| AWS Well-Architected Review | Set `"well_architected": "security"` to run the live Security pillar assessment, or save `aws-well-architected-review.json` from the upstream skill and omit the setting to import its results. | Reads the live AWS framework TOC, enumerates and fetches all published Security pillar practices, and reviews them against current project evidence. The report records coverage, candidate findings, unresolved evidence and the public sources. |
| AWS Threat Designer | Use the optional native image and save `architecture.png` in the approved project artifact directory, or supply the upstream CLI's `threat-designer.json` export and omit `"threat_designer": "native"`. | Calls the upstream STRIDE architecture workflow on the selected diagram through the approved Bedrock bridge, or imports the completed upstream result. |

Attach the first two gateways to `sra-workbench-private` at their specified addresses. Mount scoped credentials below `private/` and pass the corresponding `/run/sra-secrets/...` paths. Only the configured connector ports are opened. The approved architecture diagram is sent to the configured Bedrock model in native mode. Use a Bedrock model with vision and tool calling.

## Enable the live AWS documentation reader

Set `SRA_WA_DOCS_URL=http://172.30.231.14:8771/aws-wa` in `.env`, then start with:

```sh
docker compose --profile well-architected up -d --pull never --wait
```

The dedicated reader can fetch public pages over TLS from `docs.aws.amazon.com`. It accepts fixed document paths and has no assessment volume or company credentials. The workbench sends only public reference names to the reader. Use an organisation-operated equivalent for networks that route access to AWS public documentation through an approved internal bridge.

The workbench adapts the upstream [live corpus procedure](https://github.com/aws/agent-toolkit-for-aws/blob/ac2723c5ce12230a2a52757ce2c8f6704455b503/skills/core-skills/aws-well-architected-review/references/phase-live-inventory.md) for the Security pillar. Its automated review covers project documentation and preserves missing evidence explicitly. Full framework reviews, lenses and deployment of AWS guardrails are outside this mode. They can be assessed in the original upstream skill and imported as reviewed evidence.

## Build with native Threat Designer

On an approved build machine, obtain the [upstream Threat Designer CLI 0.9.2 source](https://github.com/awslabs/threat-designer/tree/bc067d70594ce975cbccbf54c545a216be02d88c/cli). Use an approved Python 3.12 Linux environment on the target CPU architecture to build wheels from that `cli` directory and obtain its dependencies. Store the wheels in a separate `wheelhouse/` directory. On the machine that has the standard approved base image, run:

```sh
docker build --pull=false --network=none --target workbench-tools \
  --build-context threat_wheels=./wheelhouse -t sra-workbench-corporate:tools .
```

Set `SRA_IMAGE=sra-workbench-corporate:tools` in the Compose `.env`. Normal assessments, approved API reads and export imports also work in the standard image. See the [Guardian operation API](https://github.com/Threat-Vector-Security/guardian-agent/blob/main/docs/reference/GUARDIAN-API.md), [CISO Assistant source](https://github.com/intuitem/ciso-assistant-community), and [AWS skill output reference](https://github.com/aws/agent-toolkit-for-aws/blob/main/skills/core-skills/aws-well-architected-review/references/structured-output.md) for upstream formats.
