# SRA Workbench — personal Docker edition

单用户、本地浏览器。填项目名称和 Confluence 项目主页，选择新项目或架构变更。配置好公司连接以后，点击 **Start assessment** 会自动读资料、调用公司 Bedrock、生成七部分 SRA、把报告写到批准的 Confluence 父页面。页面只展示项目、运行状态和报告。自动生成的页面标明 **Automated SRA draft**，风险评级和正式安全意见留待授权人员确认。

## 1. 在受管电脑上离线启动

本仓库发布源码。先从 [GitHub Releases](https://github.com/lxsupinfo/sra-workbench/releases) 下载 **Source code (zip)**，在允许获取基础镜像和 Debian 软件包的环境中，按[英文首页的构建步骤](../README.md#install-from-github)生成 Docker 镜像。经过公司批准后，将源码和 `sra-workbench-docker.tar` 转入目标电脑。Windows Docker Desktop 使用 Linux containers 模式。Apple Silicon 用 ARM64，Intel/AMD 电脑用 AMD64。

解压源码，进入含 `compose.yaml` 的目录，再运行下面的命令。

```text
docker load -i sra-workbench-docker.tar
docker compose up -d --pull never --wait
docker compose exec workbench python -m sra access-code
```

打开 **http://127.0.0.1:28765**，把终端中输出的访问码填到本机工作台。访问码随本地数据卷持久保存，服务不把它写入日志。关闭用 `docker compose stop`。浏览器入口绑定 loopback，Docker Compose 使用 `pull_policy: never`。

隔离初始化容器需要 **NET_ADMIN** 在专用网络命名空间安装出站规则和删除默认路由，且它从不挂载评估数据。初始化完成后它降权；工作台以非 root、无 capabilities 和只读根文件系统运行。如果公司的 Docker 策略禁止特权初始化，请让 IT 提供等价的网络管控，保持隔离启动条件。默认没有已启用的连接。

## 2. 配置已经获准的公司私有连接

先复制 `.env.example` 为 `.env`，填写对应项。连接只接受下列隔离网固定地址。公网 URL、DNS 目标、重定向和其他地址会被拒绝。列出的 TLS 名称仅作证书校验，不会用于 DNS 查询。

| 配置 | 用途 |
| --- | --- |
| `SRA_ROVO_URL` | 公司在 Docker 内提供的 **MCP Streamable HTTP** 桥，固定为 `https://172.30.231.10:<端口>/<路径>`。桥必须走公司明确批准的连接路径。 |
| `SRA_ROVO_TLS_NAME` / `SRA_PRIVATE_CA_FILE` | 桥的 TLS 证书名称；必要时挂载公司 CA。默认要求 HTTPS。 |
| `SRA_ROVO_SITE` / `SRA_ROVO_CLOUD_ID` | Confluence Cloud 站点（作为证据引用）和公司站点 ID。工作台不会直接连接该站点的公网 URL。 |
| `SRA_ROVO_SPACES` / `SRA_ROVO_SPACE_IDS` | 用空格分隔的批准空间 key，及可选空间 ID。Rovo 返回的空间元数据需与配置匹配。 |
| `SRA_ROVO_AI_CLASSES` | 可选的逗号分隔分类允许列表；启用后，未知分类也会从推理输入排除。 |
| `SRA_ROVO_WRITE_PARENT` | 经批准的数值父页面 ID，须是当前项目主页或同一空间中的直属子页。填 `project` 时，在每个获准项目的主页下生成报告。留空时只产生本地报告。 |
| `SRA_BEDROCK_URL` / `SRA_BEDROCK_TLS_NAME` | 公司 Bedrock Converse 网关，固定为 `https://172.30.231.11:<端口>`；也可指定网关提供的固定 Converse 兼容路径。使用根路径时调用 `/model/{modelId}/converse`。 |
| `SRA_BEDROCK_MODEL_ID` | 公司批准的 Bedrock 模型 ID。模型和区域选择由公司管理。 |
| `SRA_CONTROL_IDS` | 经批准的项目控制清单。留空使用 16 项试点清单，并明确报告覆盖范围。完整 NIST 5.2.0 目录随镜像打包。 |
| `SRA_ROVO_READ_CHILDREN` | 默认探索项目主页下最多三层；设成 `0` 保留主页、显式映射的证据页和指定基线。 |

如果桥已经以公司容器运行，需由有权管理它的人把它加入专用桥网络。下面的容器名替换成批准的实际名称，应用仍没有默认路由或任意连接能力。

```text
docker compose up -d --pull never --wait network_guard
docker network connect --ip 172.30.231.10 sra-workbench-private COMPANY_ROVO_BRIDGE
docker network connect --ip 172.30.231.11 sra-workbench-private COMPANY_BEDROCK_BRIDGE
docker compose up -d --pull never --wait
```

**Rovo 以你的公司授权身份运行**。读工具需要 `searchConfluence` 和 `getConfluenceContent`，写回还需要 `createConfluenceContent`，以及它对 `private: true` 的支持。工作台通过预先授权的桥调用 MCP，无内置公网 OAuth 流程。桥须确认调用者是你本人、公司策略允许将源证据用于指定的 Bedrock 和父页。工作台请求创建私密页面，正文保留未签核标识。用试点页面确认可见范围符合你们的访问规则。

公司桥需要认证时，使用公司批准的凭证机制，把专用令牌分别挂为 `private/rovo.token` 和 `private/bedrock.token`，设 `SRA_ROVO_TOKEN_FILE` 和 `SRA_BEDROCK_TOKEN_FILE` 指向容器内的 `/run/sra-secrets/…`。确保租户批准的 UID 10001 能读取，只读挂载。不要把令牌写在网址、`.env`、项目页或报告里。原生 Bedrock 私网 TCP 桥可选启用区域 SigV4，配置 `SRA_BEDROCK_SIGN_REGION` 和 `SRA_BEDROCK_STS_FILE`（含 AccessKeyId、SecretAccessKey、SessionToken、Expiration 的公司短期 STS JSON）；应用不会主动调用 AWS STS 取凭证。首选公司已管理的 Bedrock 网关；原生签名尚需对公司私网端点验收。

## 3. 工作台具体做什么

- 读取项目主页、同一空间且能确认归属的子页面，最多三层、每次十八页，包含指定的旧架构页。可通过项目映射优先指定关键配置、测试和切换证据页。保留页面 ID、版本及可用日期。附件和宏中的内容可先整理成已批准的项目证据页。
- 在获准正文的所有位置查找与控制相关的证据。按批发送选定摘录和控制，每批最多八项控制、六段摘录和 16,800 个正文字符。明显的凭证和邮件地址所在行会跳过，受限制的分类不进入推理。本地过滤是补充，公司桥及 Bedrock 仍受你们既有 DLP 管控。
- 生成候选发现、业务影响、整改办法和关闭测试。引用定位到页面版本和本地提取文本的行号。缺少证据或当前资料相互冲突时，列出需要补的证据。架构变更只有在前后均能引用原文时才列为差异。风险评级和接受决定保留待确认。
- 每次只创建一份私密报告。写入结果不确定时，**Check for the existing Confluence page** 仅查找并核实同一报告，不发起第二次创建。
- 原始页面在处理时进入内存，持久化项目状态、报告和用于引用的有限摘录。数据卷应放在公司批准且受加密保护的存储、备份和删除策略内。
- 独立评估工具会在项目页和报告里显示运行结果、记录数和来源。CISO Assistant 与 Guardian Agent 读取已绑定记录，AWS Threat Designer 可运行上游流程，AWS Well-Architected 可自动检查 AWS Security Pillar 的公开建议，也支持导入既有评估。详见[工具接入](assessment-tools.md)。
- 事实和发现会分别送到独立复核步骤，核对引文是否支持结论、环境和阶段。证据不足或冲突会生成待核验事项。复核服务不可用时，报告留在本地供重试。正文保留七节，工具明细和逐控制证据可从项目的 **View evidence appendix** 查看。

## 4. 验收范围

离线镜像运行不拉取任何包。初始化后网络只放行已建立连接及明确配置的连接器目标地址和端口。公司连接器的下游路由由公司控制并确认。

启用 `well-architected` 后，由独立容器获取 AWS 公开目录和最佳实践页面。该容器没有公司项目挂载、评估数据库或连接凭证。它只转发固定格式的公开资料请求。项目材料仍只进入批准的 Bedrock 路径。

已用合成 HTTPS Rovo / Bedrock 接口验证流程。配置好公司连接后，先用试点项目的页面 ID 运行：

```sh
docker compose exec workbench python -m sra doctor --project-page 123456789
```

命令会检查项目读权限、Bedrock 是否能返回固定测试 JSON，以及配置写回时的目标、搜索和私密创建能力。这个检查不会把项目正文发给 Bedrock，也不会创建页面。在工作台发起一次获准的试点评估即可实测报告写权限及可见范围。

- [Rovo MCP 工具](https://developer.atlassian.com/cloud/rovo-mcp/guides/supported-tools/)
- [Bedrock Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html)
- [NIST OSCAL 官方内容](https://github.com/usnistgov/oscal-content)
