import React, { useRef, useState } from 'react';
import { Clipboard } from '@wailsio/runtime';
import { X, Edit } from '../../icons';

interface ImportModalProps {
  show: boolean;
  onClose: () => void;
  importText: string;
  setImportText: (val: string) => void;
  importError: string;
  importLoading: boolean;
  onImportManual: (content?: string) => void;
  onOpenCreateCustom: () => void;
}

export const ImportModal: React.FC<ImportModalProps> = ({
  show, onClose, importText, setImportText, importError, importLoading,
  onImportManual, onOpenCreateCustom,
}) => {
  const fileRef = useRef<HTMLInputElement>(null);
  const [kind, setKind] = useState('auto');
  const [fileName, setFileName] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [fileError, setFileError] = useState('');
  const [server, setServer] = useState('');
  const [flavor, setFlavor] = useState('anyconnect');
  const [group, setGroup] = useState('');
  if (!show) return null;
  const ovpn = kind === 'openvpn' || /(?:^|\n)\s*(?:client|auth-user-pass|remote\s+|<ca>)/m.test(importText);
  const oc = kind === 'openconnect';
  const field = 'w-full p-2.5 bg-[#121317] border border-white/10 rounded-xl text-xs text-white focus:outline-none focus:border-white/40';
  const submit = () => {
    if (oc) {
      onImportManual(JSON.stringify({ type: 'openconnect', server: server.trim(), flavor, username, password, ...(group ? {auth_group: group} : {}) }));
    } else if (ovpn) {
      onImportManual(JSON.stringify({
          key_passphrase: (() => {
            const field = document.getElementById('splitix-ovpn-key-passphrase') as HTMLInputElement | null;
            const value = field?.value;
            if (field) field.value = '';
            return value || undefined;
          })(),
          key_unlock_consent: (document.getElementById('splitix-ovpn-key-unlock-consent') as HTMLInputElement | null)?.checked === true ? true : undefined,
           splitix_format: 'openvpn', content: importText, username, password, name: fileName.replace(/\.ovpn$/i,'') }));
    } else onImportManual(importText);
  };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4">
      <div className="modern-surface rounded-3xl w-full max-w-md p-5 shadow-2xl border border-white/20 max-h-[92vh] overflow-y-auto">
        <div className="flex items-center justify-between pb-3 border-b border-white/10">
          <div><span className="font-semibold text-xs text-white block">Add Configuration</span>
            <span className="text-[10px] text-zinc-400">Xray and native sing-box profiles</span></div>
          <button onClick={onClose} className="text-zinc-400 hover:text-white" aria-label="Close"><X className="w-4 h-4"/></button>
        </div>
        <div className="mt-3.5 space-y-3">
          <select className={field} value={kind} onChange={e=>{setKind(e.target.value);setFileError('');setUsername('');setPassword('');}}>
            <option value="auto">Share links / native JSON</option>
            <option value="openvpn">OpenVPN (.ovpn)</option>
            <option value="wireguard">WireGuard (.conf)</option>
            <option value="openconnect">OpenConnect / AnyConnect</option>
          </select>
          {oc ? <>
            <input className={field} value={server} onChange={e=>setServer(e.target.value)} placeholder="https://vpn.example.com" aria-label="VPN server"/>
            <select className={field} value={flavor} onChange={e=>setFlavor(e.target.value)}>
              {['anyconnect','gp','fortinet','f5','pulse','nc'].map(f=><option key={f} value={f}>{f}</option>)}
            </select>
            <input className={field} value={group} onChange={e=>setGroup(e.target.value)} placeholder="Authentication group (optional)"/>
            <p className="text-[10px] text-zinc-400">For certificate or session-cookie authentication, import a native OpenConnect JSON object instead. Interactive MFA/SSO is not supported yet.</p>
          </> : <>
            <input type="file" accept=".ovpn,.conf,.json,.txt" ref={fileRef} className="hidden" onChange={async e=>{
              const f=e.target.files?.[0]; if(!f)return;
              try {if(f.size>2*1024*1024)throw new Error('Maximum configuration size: 2 MiB'); const t=await f.text();setImportText(t);setFileName(f.name);setFileError('');
                if(f.name.toLowerCase().endsWith('.ovpn'))setKind('openvpn');else if(f.name.toLowerCase().endsWith('.conf'))setKind('wireguard');else setKind('auto');
              }catch(err:any){setFileError(err?.message||'Cannot read file');}
              e.target.value='';
            }}/>
            <div className="flex items-center gap-2"><button type="button" onClick={()=>fileRef.current?.click()} className="px-3 py-1.5 rounded-xl bg-white/10 text-xs text-white">Choose config file</button><span className="text-[10px] text-zinc-400 truncate">{fileName || 'Local file, not uploaded'}</span></div>
            <textarea rows={7} value={importText} onChange={e=>setImportText(e.target.value)} placeholder="Paste vless://, vmess://, trojan://, ss://, hy2://, hysteria2://, tuic://, .ovpn, WireGuard config or native JSON" className={field+' font-mono select-text'} spellCheck={false}/>
          </>}
          {(ovpn||oc) && <div className="space-y-2">
            <input className={field} value={username} onChange={e=>setUsername(e.target.value)} placeholder={ovpn?"Username (if auth-user-pass)":"Username"} autoComplete="off"/>
            <input className={field} type="password" value={password} onChange={e=>setPassword(e.target.value)} placeholder={ovpn?"Password (if required)":"Password"} autoComplete="off"/>
          </div>}
          {ovpn && !oc && <p className="text-[10px] text-zinc-400">
              <span className="block space-y-2 mb-2">
                <label className="block text-xs text-zinc-300" htmlFor="splitix-ovpn-key-passphrase">Private key passphrase (if encrypted)</label>
                <input id="splitix-ovpn-key-passphrase" type="password" autoComplete="off" maxLength={1023}
                  placeholder="Private key password, separate from VPN login"
                  className="w-full p-2.5 bg-[#121317] rounded-xl border border-white/10 text-xs text-white" />
                <label className="flex items-start gap-2 text-[10px] text-zinc-400">
                  <input id="splitix-ovpn-key-unlock-consent" type="checkbox" className="mt-0.5" />
                  <span>I agree to save the unlocked private key in the local Splitix profile. The original .ovpn stays encrypted; its passphrase is not saved.</span>
                </label>
              </span>
              Use a self-contained TLS .ovpn with inline certificates/keys. External files, scripts and unsupported directives are rejected. Profiles using auth-retry interact can be imported; if a connection fails, correct the login in the profile editor before reconnecting.</p>}
          {(fileError||importError) && <div className="text-[10px] text-rose-400">{fileError||importError}</div>}
          <div className="p-2.5 rounded-xl bg-white/[0.03] border border-white/5 flex items-center justify-between">
            <span className="text-[11px] text-zinc-300">Build a legacy Xray node?</span>
            <button type="button" onClick={()=>{onClose();onOpenCreateCustom();}} className="px-2.5 py-1 rounded-lg bg-white/10 text-white text-[10px] flex items-center gap-1"><Edit className="w-3.5 h-3.5"/>Custom Builder</button>
          </div>
          <div className="flex justify-between gap-2 items-center pt-1">
            {!oc && <button type="button" onClick={async()=>{try{let t='';try{t=await Clipboard.Text();}catch(_){t=await navigator.clipboard.readText();}if(t)setImportText(t);}catch(_){}}} className="px-2.5 py-1.5 rounded-xl bg-white/[0.06] text-zinc-300 text-[11px] border border-white/10">Paste Clipboard</button>}
            <div className="ml-auto flex gap-2"><button onClick={onClose} className="px-3 py-1.5 rounded-xl bg-white/10 text-white text-xs">Cancel</button><button onClick={submit} disabled={importLoading|| (oc ? !server.trim()||!username.trim()||!password : !importText.trim())} className="px-4 py-1.5 rounded-xl bg-white text-black text-xs font-semibold disabled:opacity-40">{importLoading?'...':'Import'}</button></div>
          </div>
        </div>
      </div>
    </div>
  );
};
