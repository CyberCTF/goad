# GOAD (Game of Active Directory)

The full GOAD lab by [Orange Cyberdefense](https://github.com/Orange-Cyberdefense/GOAD): two
forests, three domains, five Windows servers, with the vulnerabilities GOAD sets up. This
repository runs it with [Isoloom](https://www.isoloom.com): [`isoloom.yml`](isoloom.yml) describes
the machines, and a controller builds the lab with [`ansible/main.yml`](ansible/main.yml): Ansible
sends each machine its PowerShell scripts ([`ansible/scripts`](ansible/scripts)) and GOAD's data
([`config.json`](ad/data/config.json)), runs them phase by phase and restarts the machines where
Windows needs it.

| Machine | Name | Domain | Windows |
| --- | --- | --- | --- |
| dc01 | KINGSLANDING | sevenkingdoms.local | Server 2019 |
| dc02 | WINTERFELL | north.sevenkingdoms.local | Server 2019 |
| dc03 | MEEREEN | essos.local | Server 2016 |
| srv02 | CASTELBLACK | north.sevenkingdoms.local (IIS, MSSQL) | Server 2019 |
| srv03 | BRAAVOS | essos.local (MSSQL, ADCS) | Server 2016 |

## Run it

In the Cyber CTF launcher (2.3.0 or later), or by hand:

```bash
isoloom generate
cd .isoloom/vagrant && vagrant up
```

About 20 GB of memory (`isoloom resources`) plus 1 GB for the controller. Each machine logs its
steps, timed, in `C:\Windows\Temp\goad\provision.log`; `ansible/ansible.cfg` prints each task's
time. Lab guide and walkthroughs: the
[GOAD documentation](https://orange-cyberdefense.github.io/GOAD/).

## Changes from upstream GOAD

The lab is GOAD's own: its data (`ad/`) is what the scripts read. How it is built is not: GOAD's
Ansible roles are replaced by the scripts, shared with
[GOAD-Light](https://github.com/CyberCTF/goad-light), and every machine goes at its own pace,
waiting for another only where it needs it. Three vulnerabilities GOAD means to set up could be
missing after its own playbook, and are set here:

- **ESC7**: GOAD's task skips itself once it has installed the module it uses; viserys.targaryen
  manages the CA here.
- **ESC13**: the issuance policy is linked to its group (greatmaster) on the first run.
- **The certificate templates** (ESC1, 2, 3, 4, 9, 13): Domain Users' right to enroll is checked on
  every run.

## Licence

GPL-3.0, as GOAD ([LICENSE](LICENSE)). This lab is deliberately vulnerable: keep it isolated.
