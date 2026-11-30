![SNITCH](S.N.I.T.C.H.png)

# SNITCH

[English](#english) · [Español](#español)

## English

Software Nosy Inspector That Calls out Hazards.

Checks vendor software before you approve it and tells you what it found in plain sentences, linPEAS style:

- **[MALO]** fix it before installing
- **[PRECAUCIÓN]** can be approved with conditions
- **[INFO]** context
- **[BIEN]** control in place

Every finding comes with the action to take. At the end you get a suggested verdict and a prioritized action list. The final call is yours.

Output is in Spanish.

### Windows

```powershell
.\snitch.ps1 -Target "D:\USB\Software"              # static analysis
.\snitch.ps1 -Target "D:\USB\Software" -Quick       # skip ClamAV, Trivy, VT and strings
.\snitch.ps1 -Mode Baseline                         # clean VM, before installing
.\snitch.ps1 -Mode Footprint -SqlCreds "sa:Password1","app:app"   # after installing
```

Optional tools in `.\tools`, `C:\Tools`, Program Files or PATH: Sysinternals (sigcheck, streams, autorunsc), exiftool, lessmsi, 7-Zip, innoextract, ClamAV, Trivy, HashMyFiles and pestudio. Missing tools are reported and skipped.

### Linux / Arch

```bash
# once
sudo pacman -S --needed perl-image-exiftool 7zip msitools innoextract unshield cabextract osslsigncode clamav python-pefile trivy
sudo freshclam
trivy fs --download-db-only
chmod +x snitch.sh

# unzip the vendor package and run as your user, not root
unzip package.zip -d ~/Software_Proveedor
./snitch.sh ~/Software_Proveedor
./snitch.sh ~/Software_Proveedor -o ~/SNITCH_out --no-clam   # faster first pass
```

Static analysis only. One upside: it opens InstallShield CABs with unshield, which you can't do on Windows without installing.

### Output

- `00_INFORME.txt` text report
- `INFORME.html` to attach to the ticket
- `hallazgos.csv` every finding
- `raw/` per tool data and errors

### Notes

- Run it on a test VM, never on a production machine.
- Nothing from the vendor folder is executed. Extracted files go to the output folder.
- `-SqlCreds` tries logins against the installed SQL Server. Test VM only.
- ClamAV and Trivy need their databases. Offline: run `freshclam` and `trivy fs --download-db-only` beforehand, then use `-TrivyOffline`.
- VirusTotal only works on Windows through sigcheck. It only looks up hashes and never uploads files.

## Español

Software Nosy Inspector That Calls out Hazards.

Analiza el software de un proveedor antes de validarlo y te lo cuenta en frases claras, estilo linPEAS:

- **[MALO]** hay que resolverlo antes de instalar
- **[PRECAUCIÓN]** se puede validar con condiciones
- **[INFO]** contexto
- **[BIEN]** control correcto

Cada hallazgo lleva la acción a tomar. Al final da un veredicto orientativo y la lista de acciones por prioridad. El veredicto final lo pones tú.

### Windows

```powershell
.\snitch.ps1 -Target "D:\USB\Software"              # análisis estático
.\snitch.ps1 -Target "D:\USB\Software" -Quick       # sin ClamAV, Trivy, VT ni strings
.\snitch.ps1 -Mode Baseline                     # VM limpia, antes de instalar
.\snitch.ps1 -Mode Footprint -SqlCreds "sa:Password1","app:app"   # después de instalar
```

Herramientas opcionales en `.\tools`, `C:\Tools`, Program Files o PATH: Sysinternals (sigcheck, streams, autorunsc), exiftool, lessmsi, 7-Zip, innoextract, ClamAV, Trivy, HashMyFiles y pestudio. Si falta alguna lo avisa y sigue.

### Linux / Endeavour

```bash
# una vez
sudo pacman -S --needed perl-image-exiftool 7zip msitools innoextract unshield cabextract osslsigncode clamav python-pefile trivy
sudo freshclam
trivy fs --download-db-only
chmod +x snitch.sh

# descomprimir el paquete y lanzar como tu usuario, no root
unzip paquete.zip -d ~/Software_Proveedor
./snitch.sh ~/Software_Proveedor
./snitch.sh ~/Software_Proveedor -o ~/SNITCH_salida --no-clam   # primera vuelta rápida
```

Solo hace el estático. Tiene una ventaja: abre los CAB de InstallShield con unshield, cosa que en Windows no se puede sin instalar.

### Salida

- `00_INFORME.txt` informe en texto
- `INFORME.html` para adjuntar al ticket
- `hallazgos.csv` todos los hallazgos
- `raw/` datos de cada herramienta y errores

### Notas

- Usar en la VM de validación, nunca en un puesto real.
- Nada de la carpeta del proveedor se ejecuta. Lo extraído va a la carpeta de salida.
- `-SqlCreds` prueba logins contra el SQL instalado. Solo en la VM.
- ClamAV y Trivy necesitan su base de datos. Sin internet: `freshclam` y `trivy fs --download-db-only` antes, y luego `-TrivyOffline`.
- VirusTotal solo desde Windows vía sigcheck. Solo consulta hashes, no sube nada.
