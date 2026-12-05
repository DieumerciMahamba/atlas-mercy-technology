"""User-confirmed photo/text printing through Windows, without launching documents."""
import json
import os
import secrets
import threading
import time
from pathlib import Path

from atlas.diagnostics import powershell_json
from atlas.equipment import print_script,ps_data
from atlas.filesystem import checked_path,fingerprint

PRINTABLE={'.jpg','.jpeg','.png','.bmp','.txt'}
PRINT_SCRIPT=r'''
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing;Add-Type -AssemblyName System.Windows.Forms
$doc=[Drawing.Printing.PrintDocument]::new();$doc.PrinterSettings.PrinterName=$a.printer
if(-not $doc.PrinterSettings.IsValid){throw 'Imprimante Windows non disponible'}
$doc.PrinterSettings.Copies=[int16]$a.copies;$doc.DocumentName='Atlas - '+[IO.Path]::GetFileName($a.path)
$image=$null;$font=$null;$stream=$null;$text='';$script:printPosition=0
try {
 $stream=[IO.File]::Open($a.path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
 if($actual -cne $a.sha256){throw 'Le document a change ; impression refusee'};$stream.Position=0
 if($a.kind -eq 'image'){$image=[Drawing.Image]::FromStream($stream);if([long]$image.Width*$image.Height -gt 50000000){throw 'Image trop grande pour impression integree'}}else{$reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true,4096,$true);try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()};$font=[Drawing.Font]::new('Arial',11)}
 $handler=[Drawing.Printing.PrintPageEventHandler]{param($sender,$e)
  $bounds=$e.MarginBounds
  if($image){$scale=[Math]::Min($bounds.Width/$image.Width,$bounds.Height/$image.Height);$w=[int]($image.Width*$scale);$h=[int]($image.Height*$scale);$left=$bounds.X+[int](($bounds.Width-$w)/2);$top=$bounds.Y+[int](($bounds.Height-$h)/2);$e.Graphics.DrawImage($image,$left,$top,$w,$h);$e.HasMorePages=$false}
  else{$chars=0;$lines=0;$remaining=$text.Substring($script:printPosition);$area=[Drawing.SizeF]::new($bounds.Width,$bounds.Height);[void]$e.Graphics.MeasureString($remaining,$font,$area,[Drawing.StringFormat]::GenericTypographic,[ref]$chars,[ref]$lines);if($chars -le 0){throw 'Mise en page du texte impossible'};$rect=[Drawing.RectangleF]::new($bounds.X,$bounds.Y,$bounds.Width,$bounds.Height);$e.Graphics.DrawString($remaining.Substring(0,$chars),$font,[Drawing.Brushes]::Black,$rect,[Drawing.StringFormat]::GenericTypographic);$script:printPosition+=$chars;$e.HasMorePages=$script:printPosition -lt $text.Length}
 }
 $doc.add_PrintPage($handler);$doc.PrintController=[Drawing.Printing.StandardPrintController]::new();$doc.Print();@{submitted=$true;printer=$a.printer;copies=$a.copies}|ConvertTo-Json
} finally {if($image){$image.Dispose()};if($font){$font.Dispose()};if($stream){$stream.Dispose()};$doc.Dispose()}
'''


class Printing:
    def __init__(self):self.lock=threading.RLock();self.plans={};self.jobs=[]
    def snapshot(self):
        with self.lock:return {'jobs':[dict(j) for j in self.jobs],'active':any(j['status']=='submitting' for j in self.jobs)}
    def preview(self,path,printer,copies=1):
        path=checked_path(path,write=True)
        if path.suffix.lower() not in PRINTABLE:raise ValueError('Impression intégrée : JPG, PNG, BMP et TXT. Les PDF/Office s’ouvrent dans leur application Windows pour l’impression.')
        identity=fingerprint(path)
        if identity['size']>25*1024**2 or path.suffix.lower()=='.txt' and identity['size']>128*1024:raise ValueError('Document trop volumineux pour l’impression intégrée (image 25 Mio, texte 128 Kio).')
        if type(copies) is not int or not 1<=copies<=20:raise ValueError('Choisissez de 1 à 20 copies.')
        import hashlib
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        available=powershell_json(print_script(''),45)['printers']
        if not isinstance(printer,str) or printer not in {p['Name'] for p in available}:raise ValueError('Choisissez une imprimante Windows installée.')
        token=secrets.token_urlsafe(24);plan={'path':str(path),'identity':identity,'sha256':digest,'printer':printer,'copies':copies,'expires':time.time()+120}
        with self.lock:
            self.plans={k:v for k,v in self.plans.items() if v['expires']>time.time()}
            if len(self.plans)>=20:raise ValueError('Trop de demandes en attente.')
            self.plans[token]=plan
        return {'token':token,'path':str(path),'printer':printer,'copies':copies,'word':'IMPRIMER','size':identity['size']}
    def launch(self,token,word):
        with self.lock:
            plan=self.plans.pop(token,None)
            if not plan or plan['expires']<time.time() or word!='IMPRIMER':raise ValueError('Aperçu expiré ou confirmation incorrecte.')
            path=checked_path(plan['path'],write=True)
            if fingerprint(path)!=plan['identity']:raise ValueError('Le document a changé ; préparez un nouvel aperçu.')
            if self.snapshot()['active']:raise ValueError('Attendez la soumission du document précédent.')
            job={'id':secrets.token_hex(16),'path':str(path),'printer':plan['printer'],'copies':plan['copies'],'status':'submitting','created':time.time(),'error':''}
            self.jobs.insert(0,job);self.jobs=self.jobs[:50]
        def worker():
            try:
                if fingerprint(checked_path(plan['path'],write=True))!=plan['identity']:raise ValueError('Le document a changé avant son impression.')
                data={'path':plan['path'],'sha256':plan['sha256'],'printer':plan['printer'],'copies':plan['copies'],'kind':'text' if path.suffix.lower()=='.txt' else 'image'}
                powershell_json(ps_data(data)+PRINT_SCRIPT,120)
                with self.lock:job.update(status='submitted',finished=time.time())
            except Exception as exc:
                with self.lock:job.update(status='error',error=str(exc),finished=time.time())
        threading.Thread(target=worker,daemon=True).start();return {'ok':True,'id':job['id']}
