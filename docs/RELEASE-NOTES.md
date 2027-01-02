# Source and release notes

## 3.5.1 — 2027-01-02

<!-- auto-summary -->
Server 3.5.1, packages 3.5.0, Linux 3.5.0, Windows 3.5.0, Guard 3.3.0, agent protocol 1, database schema 3.

Changed source components since the previous publication: integration, interface, release-identity, server-boundary, server-deployment, verification.
<!-- /auto-summary -->

Server 3.5.1 only. The agents, their packages and Guard are those published with 3.5.0. Agent protocol 1; database schema 3. The pages now say the same about the same host, and say when they do not know. Upgrade and return: [MAINTENANCE.md](MAINTENANCE.md#from-350-to-351).

### Hosts whose agent was removed

- **A deviation does not leave *To verify* with its agent.** When WinGet was removed from a host whose Windows Update agent was well, an open `SOURCE_NOT_CONFIRMED` or `LOCAL_POLICY_CHANGED` of WinGet vanished from *Operations*, and the host was called *Healthy*. It now stays until an administrator has marked it as reviewed.
- After a confirmed removal *Operations* shows the channel as *Uninstalled*, and its last inventory as *Historical*, never as *Current*. *Package inventory* counts such a host as incomplete, keeps its packages and marks them as historical. WinGet is optional: a removal that leaves nothing open is no problem of the host, and *Agent management* still says that it was removed.
- *Agent management*, *Host inventory* and *Rollout status* take over hosts, names and the contact threshold that changed meanwhile.

### Nothing looks newer than it is

- A page that waits because a field, menu or dialog is in use says so. So does one whose refresh failed: with the time of the last successful one, and a notice until it works again. A number that was never loaded is a dash and not zero.
- When the session has ended, every page says so and offers no control until you have signed in again.
- An answer that comes late does not replace a newer one, also when it says that the host does not exist. A host that was deleted meanwhile is called that, and its controls disappear.
- *No upgrade offered* for WinGet needs a complete, current inventory. An agent that is registered and has sent nothing is shown as *Awaiting inventory*, with the button to ask for one.

### Filters and schedules keep their scope

- A filter or a schedule whose site, group, environment, team, system or distribution is no longer in the inventory shows it as *not in current list* and gives no hosts. Before, some pages quietly became *All*, and saving a dynamic schedule could then reach more hosts.
- The choice of hosts for a schedule outlives the search and a change of the action. The page counts what is chosen, what the search hides and what is left out.
- *Updates available* on the Dashboard opens the hosts that it counts.

### Orders and results

- When the answer to an order is lost, the page says that nobody knows whether it was carried out, and sends nothing again by itself. An order from *Patches* can be sent again: it is carried out once.
- What was saved is called saved, also when the page could not be read again afterwards. Each action in *Settings* says what it did, and leaves policies that are typed and not saved alone.
- A link to one result opens exactly that run and host in *Scheduling*, however old it is and whatever the filters are. The latest job of a host is the one that ended last, also when it was refused before it started.
- Without the right to order, *Patches* shows the reasons and no order form.

Latest publication [3.5.1](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.5.1) on 2027-01-02. Packages 3.5.0.

Approved image `ghcr.io/dosenthegit/patchplan-home@sha256:45f59f5d8714b16f1c1affda813d83ca74e0d25b481e14021cc72b893b35bfce`

Source `41600d6b764dce93dd93e96b17eb70125a988727` · Release index SHA-256 `bdbfba59d46e46b445409c1489239cbbd291111693a44a5bf509d1b71824da90`

[Upgrade and migration](MAINTENANCE.md) · [Compatibility](COMPATIBILITY.md) · [Protocol](AGENT-PROTOCOL.md) · [Security](../SECURITY.md) · [Release evidence and scans](PRODUCTION-RELEASE.md)
