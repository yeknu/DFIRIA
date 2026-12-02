# DFIRIA

AI agent platform for **incident response, threat hunting and digital forensics (DFIR)**.

DFIRIA is an adaptation of [ARTEX](https://github.com/BaaRai/ARTEX) —an autonomous pentesting framework— repurposed for **defense**: instead of finding and exploiting vulnerabilities, it reconstructs what happened during an incident, scopes its impact and proposes containment, with a human operator always in control.

> ⚠️ **Status: early development.** For now this repository holds the project documentation and the first in-house feature (operator request board) as a patch over ARTEX. The ARTEX codebase has **not** been imported yet.

---

## Idea

A portal where the analyst defines the case and the accesses (Windows or Linux accounts, Microsoft Sentinel, Defender or any other EDR), and a set of coordinated agents investigates on that information: they start from a hypothesis, query wherever they have access and request what they are missing.

The design inherited from ARTEX:

- **Planner + workers:** one agent dispatches intents and several execute them with real tools.
- **Dual graph:** separates each task's exploration from a shared asset graph (here: hosts, accounts and IoCs of the case).
- **Approval gate:** every write action requires human approval.
- **Encrypted secret store** and a **per-task sandbox** in disposable containers.

## First feature: operator request board

Everything an investigation needs from the person, in one place and answered asynchronously, **without pausing** the agents:

- **Accesses:** from the first incident description, the agent lists the accesses it needs (system, least privilege, what for), so the operator can obtain them from the client.
- **Context questions:** the questions only a person can answer — _"Was server X rebooted on purpose at 03:10?"_, _"Who owns account Y and what is its role?"_.
- Each answer returns to the agents as an operator instruction on their next round.

Implementation in [`patches/dfiria-01-peticiones-al-operador.patch`](patches/).

## Roadmap

- [x] Operator request board (accesses + context questions)
- [ ] DFIR agent prompts and goal validation
- [ ] Credential broker (inject credentials without exposing them to the model)
- [ ] Connectors: Microsoft Sentinel and Defender (KQL), Entra, first EDR
- [ ] Analysis image: Hayabusa, Chainsaw, Plaso, Volatility, YARA, Sigma
- [ ] Timeline, evidence hashing and chain of custody
- [ ] Spanish UI

## Intended use

DFIRIA is a **defensive** tool, to be used only against systems you **own or are explicitly authorized** to work on by their owner (an incident response engagement, your own organization's assets, or an isolated lab). A client's credentials and telemetry are sensitive data: the tool runs on a dedicated machine, logs every query per case, and never installs anything on the client's hosts.

## License and attribution

Derivative work of **[ARTEX](https://github.com/BaaRai/ARTEX)**, under **GNU AGPL-3.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). The AGPL requires that, if you offer a modified version to users over a network, you make the complete source code available to those users.
