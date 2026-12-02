# Assessment tools

The workbench matches tool inputs to the verified numeric Confluence project page ID before collecting them. It records each tool's status, result reference, elapsed time and the number of reportable records. A failed tool stays visible while the NIST draft and other tool stages continue. Existing CISO Assistant and Guardian evidence is read by default. Formal risk decisions follow your organisation's workflow.

Set `ciso_register_drafts` to `true` with a mapped `ciso_assessment` to register independently supported project risks in an unlocked, planned or in-progress assessment. Use a credential authorised to create scenarios in that assessment. Registration runs after current source, review and required tool checks pass. Drafts have stable references and an evidence citation. A lost response is resolved by looking up the draft; an uncertain creation is held without another create request. Workbench-created drafts are excluded from the independent CISO evidence input.

Set `guardian_review_model` to the exact model name configured on the mapped Guardian project workspace to enable `ai.run`. Use the Guardian loopback `ollama` provider with a local model or an approved loopback bridge. The Workbench checks the provider and model and the project revision before use. The project-scoped credential needs `ai:invoke`, `security:read` and `projects:read`. The review sends only the selected Guardian architecture and a bounded design-review task. It reports questions and evidence requests. They are not scored as confirmed deployment findings. After an interrupted request the workflow looks up the existing job instead of starting the same review again.

Set `required_tools` in a project mapping to hold Confluence write-back until those tool stages are complete. Explicitly enabled native Threat Designer, native Well-Architected, Guardian independent review and CISO draft registration also require their tool stage to complete. The draft remains available locally for review and retry. A complete result in the selected mode can satisfy the tool gate. Partial, failed and missing results keep the hold visible.

To associate records automatically, provide a citation to the exact current project page, its numeric version and a short verbatim quote. CISO Assistant uses the first two lines of the risk scenario description:

```text
SRA evidence: page 9403 v6
The next line is the exact quotation from the approved project page.
```

Guardian uses the linked finding's `evidence.sra` object with string fields `page`, `version` and `quote`. Well-Architected uses its validated project citation automatically for native reviews. An AWS export can include the same fields in a finding's `project_evidence` object. The workbench links a citation only when it matches exactly one evidence-backed risk. The record shows a shared source and carries no independent risk rating. An explicit, reviewed `tool_evidence_links` entry takes precedence, including for conflicts. Threat Designer scenarios stay design hypotheses until linked to project evidence.

## Project mapping

Create `private/projects.json` in the local Compose directory. Set the IDs for the tools in scope. These are sample IDs.

```json
{
  "123456789": {
    "ciso_assessment": "1a0e43ea-615a-4cfa-98df-219b9fa27e83",
    "guardian_project": "example-guardian-project",
    "well_architected": "security",
    "well_architected_practices": ["SEC03-BP02", "SEC04-BP02"],
    "required_tools": ["CISO Assistant", "Guardian Agent", "AWS Well-Architected Review", "AWS Threat Designer"],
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

`evidence_pages` and `decision_controls` are optional. Mapped pages must resolve inside the approved project's Confluence tree. Discovery follows approved descendants up to three levels and reads up to eighteen pages per run, including any designated baseline. Put important evidence pages in the mapping to prioritise them. Supported evidence kinds are `document`, `architecture`, `policy`, `configuration`, `test`, `change`, `attestation`, and `vendor-reference`. Phases are `current`, `target`, `transition`, and `prior`. The project page and prior baseline are supplied through the existing project form. A decision control must be in the configured NIST scope. The report highlights its findings or evidence requests ahead of a decision. Assessment scope, ratings and approval can remain pending.

### Link tool records to project evidence

Set `tool_evidence_links` in the project mapping to link named tool records
to a scoped NIST control and the current evidence for that control. Use the
tool run reference, record reference and title returned by the adapter. The
`finding` object gives the approved page ID and version and its quoted
project evidence. A separate `evidence` object can cite evidence for the
tool's relationship using the same fields.

```json
{
  "tool": "Guardian Agent",
  "run": "settlement-model v5",
  "record": "G-08",
  "title": "Timing for recovery exercise DR-08 differs",
  "control": "CP-10",
  "relation": "disagrees",
  "finding": {"page": "43", "version": "3", "quote": "The register restored in 94 minutes."},
  "evidence": {"page": "45", "version": "3", "quote": "The signed recovery sheet records 52 minutes."}
}
```

Relations are `supports`, `disagrees`, `guidance`, and `scenario`.
The bot gives successfully bound project excerpts priority within the
existing assessment batch limits. Tool titles, ratings, mitigations and
comments remain outside the NIST model input. A linked conflict requires a
separate test, configuration or attestation from the same recorded
environment and phase. It holds the affected risk's ratings and the draft
for reconciliation. The report shows tool references, their contribution
and the corresponding risk or follow-up control. Tool outages and links
whose evidence or identity cannot be verified appear as follow-ups.

### Execution budgets for company acceptance

The following are initial targets to measure on the company deployment.
They are separate from the connector timeouts currently implemented.

| Stage | Routine assessment | Initial tool-stage budget | Deeper review trigger |
| --- | --- | --- | --- |
| CISO Assistant | Read the scoped assessment and open risk scenarios | 20 seconds, zero model calls | Missing approval or a material difference from the recorded risk posture |
| Guardian Agent | Read the approved diagram revision and linked findings | 25 seconds, zero model calls | Changed trust boundary or conflicting current evidence |
| AWS Well-Architected Review | Reuse a versioned export or review 5–10 relevant practices | 180 seconds and at most two model batches for targeted review | Major AWS architecture change or an explicitly requested pillar/lens review |
| AWS Threat Designer | Reuse a completed result for the same architecture revision | 5 seconds for a local import | New trust boundary or material data-flow, identity or exposure change. Run as a separate deeper assessment job |

Allocate budgets at the transport and workflow boundaries. Record input
versions, assessment mode, elapsed time, attempted and successful model
calls, status, coverage and accepted evidence references. Use the same
project and version binding when reusing results. Compare the measured
duration and claim quality across aligned, conflicting, outdated, and
unavailable cases before setting company service targets.

The workbench verifies draft system facts and findings in separate Bedrock requests using literal quoted evidence plus surrounding text. Evidence from a target or migration phase stays scoped to that phase. Claims with insufficient or contradictory evidence become requests. An unavailable review keeps the report locally for retry. Use the local **View evidence appendix** link for control-by-control detail, tool observations and base/current comparisons. Confluence receives the decision report with links to the approved original sources.

| Tool | Setup | What the bot does |
| --- | --- | --- |
| CISO Assistant Community | Add its protected HTTPS API at `172.30.231.12:<port>/api`. Set `SRA_CISO_URL`, `SRA_CISO_TLS_NAME` and `SRA_CISO_TOKEN_FILE`. | Reads the selected assessment and up to four pages of scoped scenarios. Subsequent requests use numbered pages on the pinned bridge. |
| Guardian Agent | Put a company-approved HTTPS bridge in front of its loopback server at `172.30.231.13:<port>/api/v1/operations`. Set `SRA_GUARDIAN_URL`, `SRA_GUARDIAN_TLS_NAME` and `SRA_GUARDIAN_TOKEN_FILE`. Enroll a credential with `projects:read` and `security:read` bound to the selected project. | Reads the diagram revision and up to four pages of linked observations using numeric cursors. |
| AWS Well-Architected Review | Set `"well_architected": "security"` to run the live Security pillar assessment, or save `aws-well-architected-review.json` from the upstream skill and omit the setting to import its results. | Reads the live AWS framework TOC, enumerates and fetches all published Security pillar practices, and reviews them against current project evidence. The report records coverage, candidate findings, unresolved evidence and the public sources. |
| AWS Threat Designer | Use the optional native image and save `architecture.png` in the approved project artifact directory, or supply the upstream CLI's `threat-designer.json` export and omit `"threat_designer": "native"`. | Calls the upstream STRIDE architecture workflow on the selected diagram through the approved Bedrock bridge, or imports the completed upstream result. |

Attach the first two gateways to `sra-workbench-private` at their specified addresses. Mount scoped credentials below `private/` and pass the corresponding `/run/sra-secrets/...` paths. Only the configured connector ports are opened. The approved architecture diagram is sent to the configured Bedrock model in native mode. Use a Bedrock model with vision and tool calling.

## Enable the live AWS documentation reader

Set `SRA_WA_DOCS_URL=http://172.30.231.14:8771/aws-wa` in `.env`, then start with:

```sh
docker compose --profile well-architected up -d --pull never --wait
```

The dedicated reader can fetch public pages over TLS from `docs.aws.amazon.com`. It accepts fixed document paths and has no assessment volume or company credentials. The workbench sends only public reference names to the reader. Use an organisation-operated equivalent for networks that route access to AWS public documentation through an approved internal bridge.

The workbench adapts the upstream [live corpus procedure](https://github.com/aws/agent-toolkit-for-aws/blob/ac2723c5ce12230a2a52757ce2c8f6704455b503/skills/core-skills/aws-well-architected-review/references/phase-live-inventory.md) for the Security pillar. The optional `well_architected_practices` list selects specific practices from the current published inventory. The report states the size of the selected and published scopes. Omitting the list evaluates the Security pillar. Full framework and lens reviews from the original upstream skill can be imported as reviewed evidence.

## Build with native Threat Designer

On an approved build machine, obtain the [upstream Threat Designer CLI 0.9.2 source](https://github.com/awslabs/threat-designer/tree/bc067d70594ce975cbccbf54c545a216be02d88c/cli). Use an approved Python 3.12 Linux environment on the target CPU architecture to build wheels from that `cli` directory and obtain its dependencies. Store the wheels in a separate `wheelhouse/` directory. On the machine that has the standard approved base image, run:

```sh
docker build --pull=false --network=none --target workbench-tools \
  --build-context threat_wheels=./wheelhouse -t sra-workbench-corporate:tools .
```

Set `SRA_IMAGE=sra-workbench-corporate:tools` in the Compose `.env`. Normal assessments, approved API reads and export imports also work in the standard image. See the [Guardian operation API](https://github.com/Threat-Vector-Security/guardian-agent/blob/main/docs/reference/GUARDIAN-API.md), [CISO Assistant source](https://github.com/intuitem/ciso-assistant-community), and [AWS skill output reference](https://github.com/aws/agent-toolkit-for-aws/blob/main/skills/core-skills/aws-well-architected-review/references/structured-output.md) for upstream formats.

## Risk ratings for automated assessments

Add the approved matrix and pre-recorded rating inputs to the project's entry in
`private/projects.json`. Use one matrix row per impact level, with likelihood
columns in the order `Low`, `Medium`, `High`. The values in this example are
illustrative. Use the organisation's approved matrix in deployment.

```json
{
  "risk_scoring": {
    "reference": "Enterprise risk matrix v3",
    "matrix": {
      "Low": ["Low", "Low", "Medium"],
      "Medium": ["Low", "Medium", "High"],
      "High": ["Medium", "High", "High"]
    },
    "ratings": {
      "CP-9": {
        "finding": {"page": "608", "version": "4", "quote": "Exact approved project excerpt describing the recovery gap."},
        "inherent": {
          "impact": "High",
          "likelihood": "High",
          "evidence": {"page": "614", "version": "2", "quote": "Exact project risk workshop rationale for these inputs."}
        },
        "residual": {
          "impact": "High",
          "likelihood": "Low",
          "evidence": {"page": "615", "version": "1", "quote": "Exact test record describing an implemented safeguard and its observed effect."}
        }
      }
    }
  }
}
```

The workbench matches inputs to the reviewed finding's exact citation and
computes the rating locally. Both rating records must cite approved pages in
the same phase and environment as the finding. A residual input requires a test
or configuration record for an implemented safeguard and a named environment.
Missing or changed evidence leaves the rating pending. The overall residual risk
and approval remain an authorised decision.

## Report language review

The workbench checks wording after rendering the report and evidence
appendix, before the workflow reaches write-back. Set `SRA_VALE_BIN` to the
absolute path of the approved [Vale CLI](https://github.com/vale-cli/vale)
executable in the workbench's runtime environment. The image carries the
checked-in rules. Supply the platform-matched executable through the approved
software process. The run records whether Vale checked the wording and which
rules flagged a line. It also records when the executable is absent or
unavailable. For a manual check, run:

```shell
vale --config=docs/report-style/.vale.ini path/to/report.md
```

The included rules use local files. Vale flags wording for review without
changing any findings, ratings or evidence.

## Evidence-first assessment and resuming a run

Each group of controls starts with a deterministic register of scoped excerpts.
The application checks exact quotations before they can anchor a finding, a
conflicting statement, a requirement, or a comparison. Evidence preparation
adds no provider calls. Simple elapsed times in factual
observations must appear in the cited evidence. When a sentence explicitly
describes a difference, the program can also verify it from two source values
with the same units. A separate review checks meaning, control mapping,
environment and proposed remediation.

Completed model batches persist in the local SQLite case. Checkpoints bind
the model, assessment code, NIST catalog, source excerpts and versions. The
workbench collects and rechecks evidence on resumption. If an approved page
drops out of scope, old checkpoints are discarded. Failed batches leave a
local draft for retry. An interruption after a possible Confluence write uses
the existing report reconciliation and one-time create guard.

## Validation with a labelled AWS test run

The development-only dependencies in `validation/requirements.txt` provide
[Hypothesis](https://github.com/HypothesisWorks/hypothesis) for generated
boundary cases and [Boto3](https://github.com/boto/boto3) for signed AWS calls.
Use an AWS CLI profile already authorised to invoke the Sonnet 4.6 AU
inference profile. The fixture contains only synthetic project material. The
gold file is used for local scoring after inference. Each request has a unique
run label for model invocation logs when those logs are enabled. Confluence
write and readback occur in a local simulation. A new output directory is
created for each run.

```shell
python -m pip install -r validation/requirements.txt
python -m unittest discover -s validation -p 'test_properties.py'
PYTHONPATH=. python validation/bedrock_assurance.py --profile AWS_PROFILE_NAME \
  --variant local-grounding --output /path/to/local/validation-results
```

The validation command enforces a per-run request and token allowance.
Model runtime dependencies remain isolated from the application image.

## Bedrock input and output contracts

The project profile, control assessment, claim review and live AWS
Well-Architected review use versioned JSON
schemas in `sra/ai_contracts.py`. The local application verifies the request
shape, scope fields, excerpt count and payload size before transmission. It
enforces the response schema and exact set of requested record IDs before
passing facts to the source and semantic checks. Malformed responses stop the
affected batch and can be retried using the saved checkpoints.

Set `SRA_BEDROCK_STRUCTURED_OUTPUT=1` for an approved Bedrock Converse gateway
known to support native JSON-schema responses. Leave the setting off for a
gateway that only accepts the original Converse request shape. Local
validation applies in both modes. The independent open-source
[jsonschema](https://github.com/python-jsonschema/jsonschema) validator
checks the schemas and conformance cases in the optional offline test suite.

## Evidence selection and batch limits

Ranking combines the NIST title and objectives with evidence type and signs of
a recorded result, an actual configuration, or a signed record. These signals
prioritise excerpts for the model; the evidence and review stages still decide
whether a finding is supported. Where approved sources identify the same event
in the same environment and phase, paired records may be selected together.
Applicable policy excerpts and existing prior, transition, and target context
are considered separately from observations.

A batch is split when the leading references for its controls do not fit.
Each request keeps the existing limit of eight controls and six excerpts,
with a separate 32,000-byte budget for encoded evidence. The evidence
appendix records the batch, proposed references and selection signals.
Completed checkpoints are keyed to the control group and the actual material,
so moving an unchanged group does not itself trigger model work.

## Source quotations and vendor references

Evidence citations retain the exact original span. The validator accepts a
unique match after folding whitespace and displaying the labels of ordinary
Markdown links. Ambiguous matches and changes to the wording or figures
require new evidence. For vendor defaults, a longer, uniquely located passage
can be reduced to the short original clause that establishes the default.

Set an upstream product manual's evidence kind to `vendor-reference` in
`evidence_pages`. Vendor references are eligible for assessment and source
citations. Project profile facts, binding project requirements and deployed
control gaps require project evidence. Explicit defaults for privileged access
or transport without TLS appear in the documented product defaults table if
independent verification supports them. Deployment checks appear in the
evidence requests with the applicable control IDs.

## Project evidence hub

The Bot confirms the project scope and authorised documents before running
Threat Designer. It then collects the scoped CISO, Guardian and AWS
Well-Architected results. Before the NIST assessment it prioritises up to
six distinct, recognised threat scenarios. The selector searches the
already authorised project excerpts for current test, configuration or
attestation records about the affected asset. Only the matching excerpts
enter the existing per-control and batch budgets. Tool narratives are
retained in the appendix.

Independent NIST review determines whether a candidate becomes a control
finding. Only a single verified finding supported by the same scoped
evidence can receive an automatic scenario link. The report ties it to the
existing Risk, Gap and Threat IDs. Missing, mismatched or inconclusive
evidence produces a verification task. The tool's scenario or suggested
safeguard carries no risk rating. This selection and linkage add no model
calls.

The local SQLite database keeps a case-scoped snapshot of approved source
metadata and filtered excerpts. An unfinished run resumes its open snapshot
when the project, approved excerpts, model, assessment controls, mapping
and implementation match. A different input or a sealed decision starts a
new snapshot.

Each tool records its status as soon as it starts and commits its own result
when it finishes. The Hub records its attempt number, result reference,
timing and a fingerprint of the accepted result. After interruption, the
abandoned attempt is recorded and the live records are checked again.
The plan, assessment and verification depend on the current tool results.
Replanning replaces those derived records together, while exact-input model
checkpoints remain available. The report and appendix read the sealed
decision and identify the evidence snapshot.

One local worker at a time can execute a case against the database. On
restart the workbench checks cases without an active worker. A lost
Confluence write acknowledgement triggers a search for the original report
by parent and digest. If the report cannot be confirmed, the case remains
uncertain for reconciliation. The recovery operation cannot create another page.

Reports group recognised conditions by their scoped original evidence.
The project issue can carry observations under several controls and tool
records. Tool links across control IDs require a configured related control
and an exact, versioned project evidence match. Distinct conditions on the
same page retain separate issues. Conditions outside the known mappings
retain their original conservative grouping. Supported recovery figures
are derived from the evidenced measurement and approved objective.

Use **Refresh with latest evidence** on a local draft to update its
snapshot. The workflow fingerprints the selected input versions for
profile extraction, each batch and independent review. It reuses
unchanged checkpoints and compatible model proposals when only local
validation changes. A removed or inaccessible source clears the affected
case's cached snapshots. Published reports retain their existing write-back
and reconciliation rules.

The verifier requires affirmative project evidence of a missed supplier
review before reporting an SR-6 gap. A risk workshop record can support the
supplier context and a request for the approved schedule and review history.
When an independently supported project risk already has a bound tool link
to an unresolved control, the report points to that risk and asks for a
control-mapping review. This preserves the original control verdict.

Native Threat Designer reuses completed results for the same case, image
content, model and tool version. If a run stops partway, exact completed Bedrock responses
can be replayed from the local checkpoint database. The upstream workflow still
runs its validation steps, and requests with changed inputs go to Bedrock.
Native Well-Architected reuses successful
model batches against the same approved excerpts, source versions,
published practice content and analysis version. The AWS documentation
reader refreshes public references to detect changes. Incomplete batches
can retry. CISO Assistant and Guardian continue to read current records.

## Optional Temporal pilot

Run the pilot separately from the standard Workbench. It accepts only the
bundled synthetic projects and a Temporal endpoint on the IPv4 loopback
interface. It exercises the Workbench's evidence selection, model request and
response validation, independent review and local report rendering. Both
connectors are simulated. Install the pinned SDK from a company-approved
package source and use the local Temporal CLI development server.

```sh
python -m pip install -r validation/temporal-requirements.txt
mkdir -p runtime/temporal-pilot
temporal server start-dev --headless --ip 127.0.0.1 \
  --db-filename runtime/temporal-pilot/workflows.sqlite
```

In a second terminal, run either fixture and note the printed case ID.

```sh
python -m validation.temporal_synthetic run --case settlement \
  --directory runtime/temporal-pilot
```

If the worker exits mid-run, restart the worker using the same case fixture,
workspace and server database. The existing execution keeps its original ID.
Export the saved Markdown draft and evidence appendix with the report command.

```sh
python -m validation.temporal_synthetic worker --case settlement \
  --directory runtime/temporal-pilot
python -m validation.temporal_synthetic report --case settlement \
  --directory runtime/temporal-pilot --id SRA-12345678
```

Workflow history holds the case ID, batch counts and indices, status, and
generic activity failures. Approved evidence, model responses and drafts stay
in the pilot workspace. The worker checks source access and versions before
new model work. It reuses committed batches after a restart and holds the case
if an assessment step is rejected or runs out of attempts. The pilot's
development server and single-host worker storage are designed for local
testing. See the [self-hosted guide](https://docs.temporal.io/self-hosted-guide)
for service deployment requirements.

```sh
SRA_TEMPORAL_CLI="$(command -v temporal)" python -m unittest validation.test_temporal_pilot -v
```
