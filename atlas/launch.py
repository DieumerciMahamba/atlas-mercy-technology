"""Lightweight native launch scene; phases come from the actual launcher."""
import json
import math
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from atlas.engine import APP_ROOT,contained


class LaunchSplash:
    def __init__(self,reduced=False):
        self.reduced=reduced
        self.folder=APP_ROOT/'.atlas/launch'/secrets.token_hex(12);self.folder.mkdir(parents=True,exist_ok=True);self.path=self.folder/'status.json';self.process=None
        self.update('Initialisation du moteur local',0,reduced=reduced)
        command=[sys.executable]
        if not getattr(sys,'frozen',False):command.append(str(APP_ROOT/'app.py'))
        command+=['--launch-scene',str(self.path)]
        try:self.process=subprocess.Popen(command,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
        except OSError:pass
    def update(self,message,step,ready=False,reduced=None):
        temporary=self.path.with_name('status-'+secrets.token_hex(8)+'.tmp')
        try:
            temporary.write_text(json.dumps({'message':message,'step':step,'ready':ready,'reduced':self.reduced if reduced is None else reduced}),encoding='utf-8')
            for attempt in range(8):
                try:os.replace(temporary,self.path);return True
                except PermissionError:
                    if attempt==7:return False
                    time.sleep(min(.01*2**attempt,.08))
        except OSError:return False
        finally:
            try:temporary.unlink(missing_ok=True)
            except OSError:pass
    def finish(self):
        self.update('Votre espace de travail est prêt',3,ready=True)


def scene(path):
    path=Path(path).resolve()
    if not contained(str(path),str(APP_ROOT/'.atlas/launch')) or path.name!='status.json':raise ValueError('Scène de lancement non autorisée.')
    import tkinter as tk
    root=tk.Tk();root.overrideredirect(True);root.configure(bg='#0c1830');root.attributes('-topmost',True)
    width,height=760,440;x=(root.winfo_screenwidth()-width)//2;y=(root.winfo_screenheight()-height)//2;root.geometry(f'{width}x{height}+{x}+{y}')
    canvas=tk.Canvas(root,width=width,height=height,bg='#0c1830',highlightthickness=0);canvas.pack()
    canvas.create_rectangle(0,0,width,height,outline='#2b4265',width=2)
    canvas.create_text(48,45,text='MERCY TECHNOLOGY',anchor='w',fill='#83a5db',font=('Segoe UI',10,'bold'))
    canvas.create_text(46,118,text='atlas.',anchor='w',fill='#f2f6ff',font=('Segoe UI',48,'bold'))
    canvas.create_text(48,187,text='Protégez votre travail.\nRetrouvez votre liberté.',anchor='w',fill='#ecf3ff',font=('Segoe UI',22,'bold'),justify='left')
    canvas.create_text(48,262,text='STOCKAGE    ·    SAUVEGARDE    ·    PERFORMANCE',anchor='w',fill='#8ca5cb',font=('Segoe UI',9,'bold'))
    status=canvas.create_text(48,346,text='Ouverture de votre espace…',anchor='w',fill='#d9e7ff',font=('Segoe UI',12))
    canvas.create_text(48,404,text='LOCAL  /  OPEN SOURCE  /  VOS DONNÉES RESTENT SOUS VOTRE CONTRÔLE',anchor='w',fill='#6983aa',font=('Segoe UI',8))
    labels=['Moteur','Protection','Interface','Prêt'];dots=[]
    for i,label in enumerate(labels):
        px=48+i*145;dots.append(canvas.create_rectangle(px,379,px+126,382,fill='#253955',outline=''))
    start=time.monotonic();features=['Sauvegardes chiffrées et versions','Synchronisation avec votre serveur','Mémoire et protection Windows','Transferts et partage d’équipe']
    def draw():
        try:data=json.loads(path.read_text(encoding='utf-8'))
        except (OSError,ValueError):data={}
        elapsed=time.monotonic()-start;step=int(data.get('step',0));reduced=data.get('reduced',False)
        canvas.itemconfigure(status,text=data.get('message','Initialisation…'))
        for i,item in enumerate(dots):canvas.itemconfigure(item,fill='#4e8cff' if i<=step else '#253955')
        canvas.delete('motion');cx,cy=610,185
        for radius in (58,85,112):canvas.create_oval(cx-radius,cy-radius,cx+radius,cy+radius,outline='#1f3c63',tags='motion')
        for i in range(9):
            angle=(elapsed*.45 if not reduced else 0)+i*math.tau/9;radius=85 if i%2 else 112;dx=cx+math.cos(angle)*radius;dy=cy+math.sin(angle)*radius
            canvas.create_oval(dx-4,dy-4,dx+4,dy+4,fill='#5f9dff' if i%3 else '#aac9ff',outline='',tags='motion')
        canvas.create_rectangle(cx-34,cy-39,cx+34,cy+39,outline='#91b8f5',width=2,tags='motion')
        for offset in (-17,0,17):canvas.create_line(cx-18,cy+offset,cx+18,cy+offset,fill='#7da7e6',width=2,tags='motion')
        canvas.create_text(cx,318,text=features[int(elapsed//3)%len(features)],fill='#87a5d1',font=('Segoe UI',9),tags='motion')
        if data.get('ready') or elapsed>20:root.after(650,root.destroy)
        else:root.after(100 if not reduced else 500,draw)
    root.bind('<Escape>',lambda _:root.destroy());draw()
    try:root.mainloop()
    finally:
        try:path.unlink(missing_ok=True);path.parent.rmdir()
        except OSError:pass
