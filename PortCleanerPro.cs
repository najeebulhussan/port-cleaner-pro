using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Runtime.InteropServices;
using System.Management;
using System.Web.Script.Serialization;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("Port Cleaner")]
[assembly: System.Reflection.AssemblyVersion("2.3.0.0")]
class BindingRow {
    public string Protocol, Address;
    public int Port, Pid;
}
class Triage {
    public int Level;
    public string Label, Reason;
}
class Owner {
    public string Name, Path, Description, Company, Project, Entry, IdentityEvidence;
    public string ActualApp { get { return string.IsNullOrEmpty(Project)?App:Project; } }
    public string App { get { return string.IsNullOrWhiteSpace(Description) || string.Equals(Description,Name,StringComparison.OrdinalIgnoreCase) ? Name : Description; } }
    public long Start;
    public int Session;
}
static class RuntimeIdentity {
    internal const string Unresolved="Runtime host only. No verifiable local project entry was found.";
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CommandLineToArgvW(string command,out int count);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr handle);
    static bool Node(string name) {
        return string.Equals(name,"node",StringComparison.OrdinalIgnoreCase) || string.Equals(name,"node.exe",StringComparison.OrdinalIgnoreCase);
    }
    static string CleanName(string raw) {
        if(string.IsNullOrWhiteSpace(raw))return null;
        var clean=new string(raw.Where(c=>!char.IsControl(c)&&char.GetUnicodeCategory(c)!=System.Globalization.UnicodeCategory.Format).Take(90).ToArray()).Trim();
        return clean.Length==0?null:clean;
    }
    internal static string NameFromManifest(string name, string title) {
        if(string.Equals(name,"vite",StringComparison.OrdinalIgnoreCase)||string.Equals(name,"next",StringComparison.OrdinalIgnoreCase)||
           string.Equals(name,"typescript",StringComparison.OrdinalIgnoreCase)||string.Equals(name,"electron",StringComparison.OrdinalIgnoreCase))return null;
        return CleanName(title)??CleanName(name);
    }
    internal static string EntryPath(string raw) {
        if(string.IsNullOrWhiteSpace(raw)||raw.Length>32767)return null;
        int count; IntPtr p=CommandLineToArgvW(raw,out count);
        if(p==IntPtr.Zero)return null;
        try {
            for(int i=1;i<count;i++){
                string a=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));
                if(a=="--enable-source-maps" || a=="--no-warnings" || a=="--watch" || a=="--experimental-strip-types" ||
                   a.StartsWith("--max-old-space-size=",StringComparison.Ordinal))continue;
                // Never treat an argument after an unrecognized runtime flag as the entry.
                if(a=="--"&&i+1<count)a=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,(i+1)*IntPtr.Size));
                if(a.Length<4||!char.IsLetter(a[0])||a[1]!=':'||(a[2]!='\\'&&a[2]!='/'))return null;
                string path=Path.GetFullPath(a);
                if(path.IndexOf(':',2)>=0)return null;
                string ext=Path.GetExtension(path).ToLowerInvariant();
                return new[]{".js",".cjs",".mjs",".ts",".cts",".mts"}.Contains(ext)?path:null;
            }
            return null;
        } catch {return null;}
        finally{LocalFree(p);}
    }
    static bool LocalRegularPath(string path) {
        try{
            var root=Path.GetPathRoot(path);
            if(new DriveInfo(root).DriveType!=DriveType.Fixed)return false;
            var item=new FileInfo(path);
            if(!item.Exists || (item.Attributes&FileAttributes.ReparsePoint)!=0)return false;
            for(var d=item.Directory;d!=null;d=d.Parent)
                if((d.Attributes&FileAttributes.ReparsePoint)!=0)return false;
            return true;
        }catch{return false;}
    }
    static string Lookup(Dictionary<string,object> json,string key){
        object v;return json.TryGetValue(key,out v)?v as string:null;
    }
    internal static string ProjectFromEntry(string path,out string manifestName) {
        manifestName=null;
        if(path==null||!LocalRegularPath(path))return null;
        if(path.Split(Path.DirectorySeparatorChar).Any(x=>string.Equals(x,"node_modules",StringComparison.OrdinalIgnoreCase)))return null;
        try {
            string dir=Path.GetDirectoryName(path);
            for(int i=0;i<5 && !string.IsNullOrEmpty(dir) && dir!=Path.GetPathRoot(dir);i++,dir=Path.GetDirectoryName(dir)){
                var file=Path.Combine(dir,"package.json");
                if(!LocalRegularPath(file))continue;
                var info=new FileInfo(file);
                if(info.Length>131072)return null;
                string txt;
                using(var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
                using(var reader=new StreamReader(stream)){
                    var b=new char[131073];int len=reader.ReadBlock(b,0,b.Length);
                    if(len>=b.Length)return null;txt=new string(b,0,len);
                }
                var json=new JavaScriptSerializer{MaxJsonLength=131072,RecursionLimit=24}.Deserialize<Dictionary<string,object>>(txt);
                if(json==null)return null;
                manifestName=CleanName(Lookup(json,"name"));
                return NameFromManifest(manifestName,Lookup(json,"productName")??Lookup(json,"displayName"));
            }
        }catch{}
        return null;
    }
    internal static void Resolve(int pid,Owner owner) {
        if(!Node(owner.Name))return;
        owner.IdentityEvidence=Unresolved;
        if(owner.Start==0||owner.Session!=Ports.SessionId)return;
        try {
            var query=new SelectQuery("Win32_Process","ProcessId="+pid,new[]{"CommandLine","CreationDate"});
            string command=null;
            using(var searcher=new ManagementObjectSearcher(new ManagementScope(@"\\.\root\cimv2"),query,new System.Management.EnumerationOptions{Timeout=TimeSpan.FromSeconds(2)}))
            using(var items=searcher.Get()){
                foreach(ManagementObject item in items){
                    using(item){
                        var created=ManagementDateTimeConverter.ToDateTime((string)item["CreationDate"]).ToUniversalTime();
                        if(Math.Abs(created.Ticks-owner.Start)>TimeSpan.TicksPerMillisecond) return;
                        command=item["CommandLine"] as string;
                    }
                    break;
                }
            }
            string entry=EntryPath(command), manifest;
            string project=ProjectFromEntry(entry,out manifest);
            if(project==null)return;
            using(var check=Process.GetProcessById(pid))if(check.StartTime.ToUniversalTime().Ticks!=owner.Start)return;
            owner.Project=project;
            owner.Entry=entry;
            owner.IdentityEvidence="Local entry matched package.json"+(manifest==null?".":": "+manifest);
        }catch{}
    }
}
static class Ports {
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr buffer, ref int size, [MarshalAs(UnmanagedType.Bool)]bool order, int family, int mode, int reserved);
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedUdpTable(IntPtr buffer, ref int size, [MarshalAs(UnmanagedType.Bool)]bool order, int family, int mode, int reserved);
    internal static List<BindingRow> Decode(byte[] bytes, bool tcp, bool v6) {
        int stride=tcp?(v6?56:24):(v6?28:12);
        if(bytes.Length<4) throw new InvalidDataException("Invalid Windows port table.");
        int count=BitConverter.ToInt32(bytes,0);
        if(count<0 || count>(bytes.Length-4)/stride)throw new InvalidDataException("Incomplete Windows port table.");
        var result=new List<BindingRow>(count);
        for(int i=0;i<count;i++){
            int o=4+i*stride;
            int addrOffset=tcp&&!v6?4:0, portOffset=v6?20:(tcp?8:4);
            int pidOffset=tcp?(v6?52:20):(v6?24:8);
            if(tcp && BitConverter.ToInt32(bytes,o+(v6?48:0))!=2)continue;
            var b=new byte[v6?16:4];Buffer.BlockCopy(bytes,o+addrOffset,b,0,b.Length);
            var addr=v6?new IPAddress(b,BitConverter.ToUInt32(bytes,o+16)):new IPAddress(b);
            int port=(bytes[o+portOffset]<<8)|bytes[o+portOffset+1];
            if(port!=0)result.Add(new BindingRow{Protocol=tcp?"TCP":"UDP",Address=addr.ToString(),Port=port,Pid=BitConverter.ToInt32(bytes,o+pidOffset)});
        }
        return result;
    }
    static List<BindingRow> Read(bool tcp,bool v6) {
        int size=0,family=v6?23:2;
        for(int retry=0;retry<5;retry++) {
            if(size<0||size>64*1024*1024)throw new InvalidDataException("Unexpected Windows port table size.");
            int capacity=size;
            IntPtr ptr=capacity==0?IntPtr.Zero:Marshal.AllocHGlobal(capacity);
            try {
                uint rc=tcp?GetExtendedTcpTable(ptr,ref size,false,family,3,0):GetExtendedUdpTable(ptr,ref size,false,family,1,0);
                if(rc==122)continue;
                if(rc!=0)throw new Win32Exception((int)rc);
                if(ptr==IntPtr.Zero||size>capacity||size<4)throw new InvalidDataException("Invalid Windows port table size.");
                var bytes=new byte[size];Marshal.Copy(ptr,bytes,0,size);
                return Decode(bytes,tcp,v6);
            }finally{if(ptr!=IntPtr.Zero)Marshal.FreeHGlobal(ptr);}
        }
        throw new IOException("Port table changed repeatedly. Refresh to try again.");
    }
    internal static List<BindingRow> Scan() {
        return (from p in new[]{true,false} from v6 in new[]{false,true} from r in Read(p,v6) select r)
            .OrderBy(x=>x.Port).ThenBy(x=>x.Protocol).ThenBy(x=>x.Pid).ToList();
    }
    internal static string Key(BindingRow r){return r.Protocol+"/"+r.Address+"/"+r.Port+"/"+r.Pid;}
    internal static string CsvCell(string value) {
        var trimmed=value.TrimStart();
        if((trimmed.Length>0 && "=+-@".IndexOf(trimmed[0])>=0) || (value.Length>0 && "\t\r\n".IndexOf(value[0])>=0))value="'"+value;
        return "\""+value.Replace("\"","\"\"")+"\"";
    }
    internal static Owner ReadOwner(int id) { return ReadOwner(id,false); }
    internal static Owner ReadOwner(int id,bool identify) {
        try {
            using (var p = Process.GetProcessById(id)) {
                var name = p.ProcessName;
                try {
                    var info=new Owner{Name=name,Path=p.MainModule.FileName,Session=p.SessionId,Start=p.StartTime.ToUniversalTime().Ticks};
                    // This is file metadata, not a verified publisher identity.
                    try {
                        var v=FileVersionInfo.GetVersionInfo(info.Path);
                        info.Description=Clean(!string.IsNullOrWhiteSpace(v.FileDescription)?v.FileDescription:v.ProductName);
                        info.Company=Clean(v.CompanyName);
                    }catch{}
                    if(identify)RuntimeIdentity.Resolve(id,info);
                    return info;
                }
                catch { return new Owner { Name=name, Session=-1 }; }
            }
        } catch { return new Owner { Name="Unavailable", Session=-1 }; }
    }
    static string Clean(string s) {
        if(string.IsNullOrWhiteSpace(s))return "";
        var cleaned=new string(s.Where(c=>!char.IsControl(c)&&char.GetUnicodeCategory(c)!=System.Globalization.UnicodeCategory.Format).Take(100).ToArray()).Trim();
        return cleaned;
    }
    internal static bool Under(string path,string folder) {
        return !string.IsNullOrEmpty(path)&&!string.IsNullOrEmpty(folder)&&
            path.StartsWith(folder.TrimEnd('\\','/')+"\\",StringComparison.OrdinalIgnoreCase);
    }
    internal static Triage Assess(BindingRow r, Owner o) {
        if(o==null || string.IsNullOrEmpty(o.Path))
            return new Triage{Level=2,Label="Unverified",Reason="Windows did not provide the executable path. Identity could not be checked."};
        string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string stem=Path.GetFileNameWithoutExtension(o.Path);
        bool system=Under(o.Path,windows);
        var systemNames=new[]{"services","wininit","winlogon","csrss","lsass","smss","svchost","explorer","dwm","taskhostw","sihost","spoolsv"};
        if(!system && systemNames.Contains(stem,StringComparer.OrdinalIgnoreCase))
            return new Triage{Level=4,Label="High concern",Reason="Uses a Windows system executable name but runs outside the Windows directory."};
        var addr=IPAddress.Parse(r.Address);
        bool loop=IPAddress.IsLoopback(addr) || (addr.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(addr.MapToIPv4()));
        bool wildcard=r.Address=="0.0.0.0" || r.Address=="::";
        bool temp=Under(o.Path,Path.GetTempPath()) || Under(o.Path,Path.Combine(windows,"Temp")) ||
                  Under(o.Path,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads"));
        if(temp && !loop)
            return new Triage{Level=4,Label="High concern",Reason="Runs from Temp/Downloads and binds beyond loopback. Verify the executable and whether this binding is intended."};
        if(temp)
            return new Triage{Level=3,Label="Review",Reason="Runs from Temp/Downloads. Verify its source. Loopback is local only."};
        if(wildcard || !loop)
            return new Triage{Level=3,Label="Review",Reason=wildcard?"All interfaces. Check whether other devices should connect. Firewall reachability was not tested.":"Non-loopback binding. Check whether other devices should connect."};
        return new Triage{Level=1,Label="Low signal",Reason="Loopback only; these checks found no obvious warning signs. This is not a malware verdict."};
    }
    internal static readonly int AppPid = Process.GetCurrentProcess().Id;
    internal static readonly int SessionId = Process.GetCurrentProcess().SessionId;
    internal static string BlockReason(BindingRow row, Owner who, List<BindingRow> all) {
        if (row.Pid <= 4 || row.Pid == AppPid || who == null || who.Start == 0 || string.IsNullOrEmpty(who.Path) ||
            who.Session == 0 || who.Session != SessionId)
            return "Windows, background services, and unidentified processes are protected.";
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\')+"\\";
        if (who.Path.StartsWith(windows, StringComparison.OrdinalIgnoreCase) ||
            new[]{"services","wininit","winlogon","csrss","lsass","smss","svchost","explorer","dwm","taskhostw","sihost","spoolsv"}.Contains(who.Name, StringComparer.OrdinalIgnoreCase))
            return "Windows system executables are protected.";
        var others = all.Where(x=>x.Pid == row.Pid && (x.Port != row.Port || x.Protocol != row.Protocol))
                        .Select(x=>x.Protocol+" "+x.Port).Distinct().ToArray();
        if (others.Length != 0) return "This process also owns "+string.Join(", ", others.Take(5))+
                                      (others.Length>5 ? ", and more" : "")+". It was not stopped.";
        if (all.Any(x=>x.Port == row.Port && x.Protocol == row.Protocol && x.Pid != row.Pid))
            return "More than one process uses this port. No process will be stopped.";
        return null;
    }
    internal sealed class Target {
        public int Pid;
        public Owner Who;
        public BindingRow[] Rows;
        public string Block;
        public string Title { get { return (Who==null?"Unknown":Who.ActualApp)+" [PID "+Pid+"]"; } }
        public string Bindings { get { return string.Join(", ",Rows.Select(x=>x.Protocol+" "+x.Port).Distinct()); } }
    }
    internal static List<Target> Plan(IEnumerable<BindingRow> selected, Dictionary<int,Owner> owners,List<BindingRow> all){
        var chosen=selected.GroupBy(x=>x.Pid).Select(g=>{
            Owner who;owners.TryGetValue(g.Key,out who);
            var group=g.ToArray();
            var keys=new HashSet<string>(group.Select(Key));
            var current=all.Where(x=>x.Pid==g.Key).ToArray();
            string block=null;
            if(current.Length==0 || !keys.IsSubsetOf(new HashSet<string>(current.Select(Key))))
                block="The selected endpoint no longer belongs to this process.";
            else if(!new HashSet<string>(current.Select(Key)).IsSubsetOf(keys))
                block="Other endpoints are open. Use Select app endpoints to review all bindings.";
            else {
                foreach(var row in current) {
                    var blocked=BlockReason(row,who,all.Where(x=>x.Pid!=g.Key || (x.Port==row.Port && x.Protocol==row.Protocol)).ToList());
                    if(blocked!=null){block=blocked;break;}
                }
            }
            return new Target{Pid=g.Key,Who=who,Rows=current.Length==0?group:current,Block=block};
        }).OrderBy(x=>x.Pid).ToList();
        return chosen;
    }
    internal static string CheckFresh(Target target,Owner now,List<BindingRow> all) {
        if(now.Start==0 || now.Start!=target.Who.Start || now.Path!=target.Who.Path || now.Session!=target.Who.Session)
            return "Process identity changed. Nothing stopped.";
        var same=Plan(target.Rows,new Dictionary<int,Owner>{{target.Pid,now}},all);
        return same.Single().Block;
    }
    internal static string StopTarget(Target target) {
        try {
            if(target.Block!=null)return "Skipped: "+target.Block;
            using(var proc=Process.GetProcessById(target.Pid)) {
                var pinned=proc.Handle;
                string problem=CheckFresh(target,ReadOwner(target.Pid),Scan());
                if(problem!=null)return "Skipped: "+problem;
                proc.Kill();
                if(!proc.WaitForExit(2500))return "Stop requested, but exit not verified.";
            }
        }catch(Exception err){return "Not stopped: "+err.Message;}
        try {
            var affected=target.Rows.Select(r=>r.Protocol+"/"+r.Port).Distinct().ToArray();
            for(int i=0;i<3;i++){
                System.Threading.Thread.Sleep(250);
                var occupied=Scan().Where(x=>affected.Contains(x.Protocol+"/"+x.Port)).ToArray();
                if(occupied.Length>0)
                    return "Process exited; still bound: "+string.Join(", ",occupied.Select(x=>x.Protocol+" "+x.Port+" (PID "+x.Pid+")").Distinct())+".";
            }
            return "Process exited; selected ports are no longer bound.";
        }catch(Exception err){return "Process exited; port recheck failed: "+err.Message;}
    }

}
class Dashboard : Form {
    readonly Color ink=Color.FromArgb(231,239,250), mute=Color.FromArgb(163,184,210), paper=Color.FromArgb(15,25,43), blue=Color.FromArgb(40,91,174);
    readonly DataGridView grid=new DataGridView();
    readonly TextBox filter=new TextBox();
    readonly ComboBox protocol=new ComboBox();
    readonly Label status=new Label(), details=new Label(), count=new Label();
    readonly Button refresh=new Button(), stop=new Button();
    List<BindingRow> rows=new List<BindingRow>();
    Dictionary<int,Owner> owners=new Dictionary<int,Owner>();
    readonly CheckBox watch=new CheckBox();
    readonly Button export=new Button(), copy=new Button(), presets=new Button(), selectApp=new Button();
    readonly Label metrics=new Label();
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer{Interval=3000};
    bool busy, hasSnapshot, modal, rebuilding;
    int sortColumn=0; bool descending;
    Dictionary<string,Triage> risks=new Dictionary<string,Triage>();
    string lastChange="";
    Label LabelFor(string value, Color c, int font, bool bold) {
        return new Label {Text=value,ForeColor=c,AutoSize=true,Font=new Font("Segoe UI",font,bold?FontStyle.Bold:FontStyle.Regular),Margin=new Padding(0,0,0,0)};
    }
    void StyleButton(Button b, string value, Color color) {
        b.Text=value; b.AutoSize=true; b.Height=34; b.BackColor=color; b.ForeColor=Color.White;
        b.FlatStyle=FlatStyle.Flat; b.FlatAppearance.BorderSize=0; b.Padding=new Padding(12,0,12,0);
    }
    internal Dashboard(bool loadNow) {
        Text="Port Cleaner Pro 2.3 | Process & Port Console"; Font=new Font("Segoe UI",10); AutoScaleMode=AutoScaleMode.Dpi;
        BackColor=paper; ForeColor=ink; ClientSize=new Size(1240,740); MinimumSize=new Size(960,545);
        StartPosition=FormStartPosition.CenterScreen;
        var shell=new TableLayoutPanel{Dock=DockStyle.Fill,Padding=new Padding(24,19,24,18),ColumnCount=1,RowCount=8};
        shell.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        for (int i=0;i<8;i++) shell.RowStyles.Add(new RowStyle(i==4 ? SizeType.Percent : SizeType.AutoSize, i==4?100:0));
        shell.Controls.Add(LabelFor("SYSTEM TOOLS   /   LOCAL NETWORK",Color.FromArgb(104,181,249),10,true),0,0);
        shell.Controls.Add(LabelFor("Port Cleaner Pro",ink,29,true),0,1);
        var intro=LabelFor("Inspect port ownership and review unusual bindings. Click any column to sort.",mute,11,false);
        intro.Margin=new Padding(0,5,0,12); shell.Controls.Add(intro,0,2);
        var top=new FlowLayoutPanel{Dock=DockStyle.Fill,AutoSize=true,WrapContents=false,Margin=new Padding(0,0,0,9)};
        var find=LabelFor("Find",mute,10,true); find.Margin=new Padding(0,9,6,0);
        filter.Width=194; filter.AccessibleName="Filter by port, process or PID"; filter.Margin=new Padding(0,5,8,0);
        protocol.DropDownStyle=ComboBoxStyle.DropDownList; protocol.Items.AddRange(new object[]{"All protocols","TCP","UDP"}); protocol.SelectedIndex=0;
        protocol.AccessibleName="Protocol filter"; protocol.Width=110; protocol.Margin=new Padding(0,5,8,0);
        StyleButton(refresh,"Refresh",blue);StyleButton(presets,"Quick filters",Color.FromArgb(40,59,86));
        StyleButton(export,"Export CSV",Color.FromArgb(40,59,86));
        var menu=new ContextMenuStrip();
        foreach(var port in new[]{"3000","5173"}) { string value=port; menu.Items.Add("Find port "+port,null,(x,y)=>{filter.Text=value;filter.Focus();}); }
        menu.Items.Add("Clear filters",null,(x,y)=>{filter.Clear();protocol.SelectedIndex=0;});
        presets.Click+=(x,y)=>menu.Show(presets,new Point(0,presets.Height));
        watch.Text="Watch changes";watch.AutoSize=true;watch.Margin=new Padding(8,9,0,0); watch.ForeColor=ink;
        count.ForeColor=mute; count.AutoSize=true;count.Margin=new Padding(0,0,0,0);
        top.Controls.AddRange(new Control[]{find,filter,protocol,presets,refresh,export,watch}); shell.Controls.Add(top,0,3);
        grid.Dock=DockStyle.Fill; grid.ReadOnly=true; grid.MultiSelect=true;grid.SelectionMode=DataGridViewSelectionMode.FullRowSelect;
        grid.AllowUserToAddRows=false;grid.AllowUserToDeleteRows=false;grid.AllowUserToResizeRows=false;grid.RowHeadersVisible=false;
        grid.AutoSizeColumnsMode=DataGridViewAutoSizeColumnsMode.Fill;grid.BackgroundColor=Color.FromArgb(21,35,58);grid.BorderStyle=BorderStyle.None;
        grid.CellBorderStyle=DataGridViewCellBorderStyle.SingleHorizontal;grid.GridColor=Color.FromArgb(42,58,83);
        grid.RowTemplate.Height=32;grid.EnableHeadersVisualStyles=false;grid.ColumnHeadersHeight=34;
        grid.ColumnHeadersDefaultCellStyle.BackColor=Color.FromArgb(39,62,95);grid.ColumnHeadersDefaultCellStyle.ForeColor=Color.White;
        grid.DefaultCellStyle.BackColor=Color.FromArgb(21,35,58);grid.DefaultCellStyle.ForeColor=ink;grid.DefaultCellStyle.SelectionBackColor=Color.FromArgb(41,77,122);grid.DefaultCellStyle.SelectionForeColor=ink;
        grid.AlternatingRowsDefaultCellStyle.BackColor=Color.FromArgb(25,41,66);
        grid.AccessibleName="Local ports and their owning processes";
        string[] headings={"Port","Protocol","Local address","Application","Executable","PID","Binding","Risk"}; int[] weights={8,9,16,19,17,8,11,12};
        for(int i=0;i<headings.Length;i++) { int j=grid.Columns.Add("col"+i,headings[i]);grid.Columns[j].FillWeight=weights[i];grid.Columns[j].SortMode=DataGridViewColumnSortMode.Programmatic; }
        grid.ColumnHeaderMouseClick+=(x,y)=>{if(y.ColumnIndex>=0){SortBy(y.ColumnIndex);}};
        grid.Columns[0].HeaderCell.SortGlyphDirection=SortOrder.Ascending;
        shell.Controls.Add(grid,0,4);
        details.Dock=DockStyle.Fill;details.AutoSize=false;details.Height=125;details.ForeColor=mute;details.Margin=new Padding(0,10,0,2);
        shell.Controls.Add(details,0,5);
        var foot=new TableLayoutPanel{Dock=DockStyle.Fill,ColumnCount=2,AutoSize=true,Margin=Padding.Empty};
        foot.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        status.Text="Ready to inspect local ports.";status.AutoSize=false;status.Height=50;status.Dock=DockStyle.Fill;status.ForeColor=ink;
        StyleButton(stop,"Review stop",Color.FromArgb(161,51,64));stop.Enabled=false;
        StyleButton(copy,"Copy endpoint",Color.FromArgb(40,59,86));copy.Enabled=false;
        StyleButton(selectApp,"Select app endpoints",Color.FromArgb(40,59,86));selectApp.Enabled=false;
        var actions=new FlowLayoutPanel{AutoSize=true,WrapContents=false,Margin=Padding.Empty};
        actions.Controls.AddRange(new Control[]{selectApp,copy,stop});
        foot.Controls.Add(status,0,0);foot.Controls.Add(actions,1,0);shell.Controls.Add(foot,0,6);
        metrics.ForeColor=mute;metrics.AutoSize=true;metrics.Margin=new Padding(0,2,14,0);
        var bottom=new FlowLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,WrapContents=false,Margin=Padding.Empty};
        bottom.Controls.AddRange(new Control[]{metrics,count});shell.Controls.Add(bottom,0,7);
        Controls.Add(shell);
        selectApp.Click+=(x,y)=>SelectEndpoints();
        export.Click+=(x,y)=>ExportRows();
        copy.Click+=(x,y)=>{
            var chosen=SelectedRows();if(chosen.Length==0)return;
            try {Clipboard.SetText(string.Join(Environment.NewLine,chosen.Select(row=>row.Protocol+" "+Endpoint(row)+" (PID "+row.Pid+")")));status.Text=chosen.Length+" endpoint(s) copied.";}
            catch(Exception err){status.Text="Copy failed: "+err.Message;}
        };
        watch.CheckedChanged+=(x,y)=>{timer.Enabled=watch.Checked;};
        timer.Tick+=async(x,y)=>{if(!busy && !modal)await RefreshPorts(null);};
        FormClosed+=(x,y)=>timer.Dispose();
        filter.TextChanged+=(s,e)=>{if(!rebuilding)ShowRows();}; protocol.SelectedIndexChanged+=(s,e)=>{if(!rebuilding)ShowRows();};
        grid.SelectionChanged+=(s,e)=>Selection();
        refresh.Click+=async (s,e)=>await RefreshPorts(null); stop.Click+=async (s,e)=>await StopSelected();
        KeyPreview=true;
        KeyDown+=async (s,e)=>{if(e.KeyCode==Keys.F5){e.Handled=true;e.SuppressKeyPress=true;await RefreshPorts(null);} else if(e.Control && e.KeyCode==Keys.F){filter.Focus();filter.SelectAll();e.SuppressKeyPress=true;}};
        if(loadNow) Shown+=async (s,e)=>await RefreshPorts(null);
        Selection();
    }
    internal void SetRows(List<BindingRow> list, Dictionary<int,Owner> map) {
        if(hasSnapshot){
            var before=new HashSet<string>(rows.Select(x=>Ports.Key(x)+"/"+owners[x.Pid].Start));
            var after=new HashSet<string>(list.Select(x=>Ports.Key(x)+"/"+map[x.Pid].Start));
            int added=after.Count(x=>!before.Contains(x)), gone=before.Count(x=>!after.Contains(x));
            if(added!=0 || gone!=0)lastChange="  |  Last change: +"+added+" / -"+gone+" at "+DateTime.Now.ToString("HH:mm:ss");
        }
        rebuilding=true;
        try{
            foreach(DataGridViewRow row in grid.SelectedRows){
                var prior=row.Tag as BindingRow;Owner oldOwner,newOwner;
                if(prior==null || !owners.TryGetValue(prior.Pid,out oldOwner) || !map.TryGetValue(prior.Pid,out newOwner) ||
                   oldOwner.Start!=newOwner.Start || oldOwner.Path!=newOwner.Path)row.Selected=false;
            }
        }finally{rebuilding=false;}
        hasSnapshot=true;rows=list; owners=map; risks=list.GroupBy(Ports.Key).ToDictionary(g=>g.Key,g=>Ports.Assess(g.First(),map[g.First().Pid])); ShowRows();
    }
    static string Endpoint(BindingRow r){return (r.Address.Contains(":")?"["+r.Address+"]":r.Address)+":"+r.Port;}
    static string Scope(BindingRow r){return r.Address=="0.0.0.0"||r.Address=="::"?"All interfaces":(IPAddress.IsLoopback(IPAddress.Parse(r.Address))?"Loopback":"Interface");}
    void ExportRows(){
        if(busy||!hasSnapshot)return;
        using(var dialog=new SaveFileDialog{Filter="CSV snapshot (*.csv)|*.csv",FileName="Ports-"+DateTime.Now.ToString("yyyy-MM-dd-HHmm")+".csv",OverwritePrompt=true}){
            DialogResult reply; modal=true;
            try{reply=dialog.ShowDialog(this);}finally{modal=false;}
            if(reply!=DialogResult.OK)return;
            try{
                var b=new StringBuilder("Protocol,Local address,Local port,PID,Application,Executable,Scope,Risk,Reason\r\n");
                foreach(DataGridViewRow item in grid.Rows){
                    var r=(BindingRow)item.Tag;
                    b.AppendLine(string.Join(",",new[]{r.Protocol,r.Address,r.Port.ToString(),r.Pid.ToString(),owners[r.Pid].ActualApp,Executable(owners[r.Pid]),Scope(r),risks[Ports.Key(r)].Label,risks[Ports.Key(r)].Reason}.Select(Ports.CsvCell)));
                }
                File.WriteAllText(dialog.FileName,b.ToString(),new UTF8Encoding(true));
                status.Text="Exported "+grid.Rows.Count+" visible endpoints.";
            }catch(Exception err){status.Text="Export failed: "+err.Message;}
        }
    }
    internal void SortBy(int col) {
        descending=col==sortColumn?!descending:col==7;
        sortColumn=col;
        ShowRows();
    }
    int CompareRows(BindingRow a,BindingRow b) {
        int n;
        var cmp=StringComparer.OrdinalIgnoreCase;
        switch(sortColumn){
            case 1:n=cmp.Compare(a.Protocol,b.Protocol);break;
            case 2:n=cmp.Compare(a.Address,b.Address);break;
            case 3:n=cmp.Compare(owners[a.Pid].ActualApp,owners[b.Pid].ActualApp);break;
            case 4:n=cmp.Compare(Executable(owners[a.Pid]),Executable(owners[b.Pid]));break;
            case 5:n=a.Pid.CompareTo(b.Pid);break;
            case 6:n=cmp.Compare(Scope(a),Scope(b));break;
            case 7:n=risks[Ports.Key(a)].Level.CompareTo(risks[Ports.Key(b)].Level);break;
            default:n=a.Port.CompareTo(b.Port);break;
        }
        return n!=0?(descending?-n:n):a.Port.CompareTo(b.Port);
    }
    static string Executable(Owner o){return string.IsNullOrEmpty(o.Path)?o.Name:Path.GetFileName(o.Path);}
    void ShowRows() {
        string q=filter.Text.Trim();int n; bool numeric=int.TryParse(q,out n);
        var previous=new HashSet<string>(SelectedRows().Select(Ports.Key));
        grid.SuspendLayout();rebuilding=true;
        try {
            grid.Rows.Clear();
            var sorted=rows.ToList();sorted.Sort(CompareRows);
            foreach(var r in sorted) {
                var who=owners[r.Pid];
                if(protocol.SelectedIndex>0 && r.Protocol!=(string)protocol.SelectedItem)continue;
                if(q.Length!=0 && (numeric ? (r.Port!=n && r.Pid!=n) :
                       who.Name.IndexOf(q,StringComparison.OrdinalIgnoreCase)<0 && who.ActualApp.IndexOf(q,StringComparison.OrdinalIgnoreCase)<0 && r.Address.IndexOf(q,StringComparison.OrdinalIgnoreCase)<0))continue;
                var triage=risks[Ports.Key(r)];
                int i=grid.Rows.Add(r.Port,r.Protocol,r.Address,who.ActualApp,Executable(who),r.Pid,Scope(r),triage.Label);grid.Rows[i].Tag=r;
                grid.Rows[i].Cells[3].ToolTipText=who.IdentityEvidence??who.App;
                grid.Rows[i].Cells[4].ToolTipText=who.Path??"Path not available";
                grid.Rows[i].Cells[7].ToolTipText=triage.Reason;
                grid.Rows[i].Cells[7].Style.ForeColor=triage.Level==4?Color.FromArgb(255,159,157):(triage.Level==3?Color.FromArgb(255,206,121):(triage.Level==1?Color.FromArgb(135,224,196):mute));

            }
            foreach(DataGridViewColumn c in grid.Columns)c.HeaderCell.SortGlyphDirection=c.Index==sortColumn?(descending?SortOrder.Descending:SortOrder.Ascending):SortOrder.None;
            grid.ClearSelection();grid.CurrentCell=null;
            foreach(DataGridViewRow row in grid.Rows){var endpoint=row.Tag as BindingRow;if(endpoint!=null && previous.Contains(Ports.Key(endpoint)))row.Selected=true;}
            count.Text=grid.Rows.Count+" of "+rows.Count+" shown";
            metrics.Text="TCP "+rows.Count(x=>x.Protocol=="TCP")+"   |   UDP "+rows.Count(x=>x.Protocol=="UDP")+"   |   "+owners.Count+" PIDs"+lastChange;
        } finally {rebuilding=false;grid.ResumeLayout();}
        Selection();
    }
    BindingRow[] SelectedRows() {
        return grid.SelectedRows.Cast<DataGridViewRow>().Select(row=>row.Tag as BindingRow).Where(x=>x!=null).ToArray();
    }
    void SelectEndpoints(){
        var pids=new HashSet<int>(SelectedRows().Select(x=>x.Pid));
        if(pids.Count==0||busy)return;
        rebuilding=true;
        try{filter.Clear();protocol.SelectedIndex=0;}finally{rebuilding=false;}
        ShowRows();
        rebuilding=true;
        try{foreach(DataGridViewRow row in grid.Rows) {
            var endpoint=row.Tag as BindingRow;
            row.Selected=endpoint!=null && pids.Contains(endpoint.Pid);
        }}finally{rebuilding=false;}
        Selection();
    }
    void Selection() {
        if(rebuilding)return;
        var chosen=SelectedRows();
        if(chosen.Length==0) {
            stop.Enabled=false;copy.Enabled=false;selectApp.Enabled=false;
            details.Text=hasSnapshot && grid.Rows.Count==0 ? "No matching endpoint. Change the filter or refresh." :
                "Select a row. Ctrl+click adds individual rows; Shift+click selects a range. Review stop never ends a process without confirmation.";
            return;
        }
        var plan=Ports.Plan(chosen,owners,rows);
        int allowed=plan.Count(x=>x.Block==null);
        stop.Enabled=!busy;copy.Enabled=!busy;selectApp.Enabled=!busy;
        if(chosen.Length!=1){
            details.Text=chosen.Length+" selected endpoint(s) | "+plan.Count+" app process(es) | "+allowed+" eligible."+
                Environment.NewLine+string.Join(Environment.NewLine,plan.Take(3).Select(t=>t.Title+": "+(t.Block??"Ready for stop review.")));
            return;
        }
        var r=chosen[0];var o=owners[r.Pid];
        var triage=risks[Ports.Key(r)];
        details.Text=o.ActualApp+"  |  "+Executable(o)+"  |  PID "+r.Pid+"  |  "+r.Protocol+" "+Endpoint(r)+Environment.NewLine+
                     (o.Path??"Executable path not available.")+Environment.NewLine+
                     (o.Entry==null ? (o.IdentityEvidence??"Application name from executable metadata.") : o.IdentityEvidence+" | Entry: "+o.Entry)+Environment.NewLine+
                     triage.Label+": "+triage.Reason+Environment.NewLine+
                     "Stop: "+(plan[0].Block??"Eligible. Review stop to confirm.");
    }
    async Task RefreshPorts(string message) {
        if(busy)return;busy=true;refresh.Enabled=false;stop.Enabled=false;
        status.Text="Reading the Windows port table...";
        try {
            var snapshot=await Task.Run(()=>{
                var list=Ports.Scan();
                return Tuple.Create(list,list.Select(x=>x.Pid).Distinct().ToDictionary(x=>x,x=>Ports.ReadOwner(x,true)));
            });
            if(IsDisposed)return;
            SetRows(snapshot.Item1,snapshot.Item2);
            status.Text=message??"Refreshed at "+DateTime.Now.ToString("HH:mm:ss")+".";
        } catch(Exception e){ if(!IsDisposed){ SetRows(new List<BindingRow>(),new Dictionary<int,Owner>());hasSnapshot=false;status.Text=(message!=null?message+" ":"")+"Refresh failed: "+e.Message; } }
        finally {busy=false;if(!IsDisposed){refresh.Enabled=true;Selection();}}
    }
    async Task StopSelected() {
        var picked=SelectedRows();if(busy||picked.Length==0)return;
        var plan=Ports.Plan(picked,owners,rows);
        var eligible=plan.Where(t=>t.Block==null).ToArray();
        if(eligible.Length>8){
            status.Text="For safety, review at most 8 app processes at a time.";
            return;
        }
        var blocked=plan.Where(t=>t.Block!=null).ToArray();
        var skipped=blocked.Length==0?"":Environment.NewLine+Environment.NewLine+"Will not stop:"+Environment.NewLine+
            string.Join(Environment.NewLine,blocked.Take(5).Select(t=>t.Title+": "+t.Block))+
            (blocked.Length>5?Environment.NewLine+"Plus "+(blocked.Length-5)+" more blocked processes.":"");
        modal=true;
        DialogResult response;
        try {
            if(eligible.Length==0){
                MessageBox.Show(this,"Nothing can be stopped from this selection."+skipped,"Review stop",MessageBoxButtons.OK,MessageBoxIcon.Information);
                status.Text="No eligible process. Nothing was stopped.";
                return;
            }
            var review=string.Join(Environment.NewLine,eligible.Select(t=>t.Title+" | "+t.Bindings));
            response=MessageBox.Show(this,"Stop "+eligible.Length+" process(es)? Unsaved work can be lost.\n\n"+review+skipped,
                "Confirm process stop",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2);
        }finally{modal=false;}
        if(response!=DialogResult.Yes){status.Text="Cancelled. Nothing was stopped.";return;}
        busy=true;stop.Enabled=false;refresh.Enabled=false;copy.Enabled=false;selectApp.Enabled=false;
        status.Text="Rechecking each process and approved endpoint before stopping...";
        string[] outcome;
        try{
            outcome=await Task.Run(()=>eligible.Select(t=>t.Title+": "+Ports.StopTarget(t)).ToArray());
        }finally{busy=false;}
        if(IsDisposed)return;
        modal=true;
        try{
            await RefreshPorts("Stop review finished for "+eligible.Length+" process(es).");
            if(!IsDisposed)MessageBox.Show(this,string.Join(Environment.NewLine,outcome)+skipped,"Stop results",MessageBoxButtons.OK,MessageBoxIcon.Information);
        }finally{modal=false;}
    }
}
static class Entry {
    static void Need(bool value,string label){ if(!value)throw new Exception(label); }
    [STAThread] static int Main(string[] args) {
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        if(args.Length==2 && args[0]=="--self-test") {
            try {
                var fixture=new byte[28];fixture[0]=1;fixture[4]=2;fixture[8]=127;fixture[11]=1;fixture[12]=0x10;fixture[13]=0xdd;fixture[24]=123;
                var r=Ports.Decode(fixture,true,false).Single();
                Need(r.Port==4317 && r.Address=="127.0.0.1" && r.Pid==123,"IPv4 native table decoder");
                var v6=new byte[60];v6[0]=1;v6[19]=1;v6[24]=0x10;v6[25]=0xe0;v6[52]=2;v6[56]=123;
                var r6=Ports.Decode(v6,true,true).Single();
                Need(r6.Port==4320 && r6.Address=="::1","IPv6 native table decoder");
                var udp=new byte[32];udp[0]=1;udp[24]=0x13;udp[25]=0x89;udp[28]=4;
                var u=Ports.Decode(udp,false,true).Single();
                Need(u.Port==5001 && u.Protocol=="UDP","UDP native table decoder");
                Need(Ports.CsvCell("=cmd")=="\"'=cmd\"","CSV formula guard");
                var parsed=new List<BindingRow>{r,r6,u};
                var owner=new Owner{Path=@"C:\Sample Tools\node.exe",Start=1,Session=Ports.SessionId};
                Need(Ports.BlockReason(r,owner,new List<BindingRow>{r})==null,"Single-port decision");
                Need(Ports.BlockReason(r,owner,parsed).Contains("4320"),"Shared process guard");
                Need(Ports.BlockReason(r,new Owner(),parsed)!=null,"Unknown guard");
                Need(Ports.BlockReason(r,owner,new List<BindingRow>{r,new BindingRow{Port=4317,Pid=50,Protocol="TCP"}})!=null,"Multiple owners guard");
                Need(Ports.BlockReason(parsed.Single(x=>x.Pid==4),owner,parsed)!=null,"System PID guard");
                var loop=new BindingRow{Address="127.0.0.1",Protocol="TCP",Port=4317,Pid=123};
                var all=new BindingRow{Address="0.0.0.0",Protocol="TCP",Port=4320,Pid=123};
                Need(Ports.Assess(loop,owner).Label=="Low signal","Loopback signal");
                Need(Ports.Assess(all,owner).Label=="Review","Wildcard signal");
                Need(Ports.Assess(loop,new Owner{Path=@"C:\Sample Tools\svchost.exe"}).Label=="High concern","System-name mismatch");
                Need(Ports.Assess(loop,new Owner()).Label=="Unverified","Unverified metadata");
                Need(RuntimeIdentity.NameFromManifest("sample-service","Sample Service")=="Sample Service","Manifest product name priority");
                Need(RuntimeIdentity.EntryPath(@"node.exe ""C:\Sample App\server\index.js"" --example value")==@"C:\Sample App\server\index.js","Absolute entry parsing");
                Need(RuntimeIdentity.EntryPath(@"node.exe server\index.js")==null,"Do not guess relative entry");
                Need(RuntimeIdentity.EntryPath(@"node.exe -e ""C:\Sample App\server\index.js""")==null,"Do not treat inline code as entry");
                var samples=Path.Combine(Path.GetTempPath(),"port-cleaner-fixture-"+Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(samples);
                string script=Path.Combine(samples,"index.js"), package=Path.Combine(samples,"package.json");
                try {
                    File.WriteAllText(script,"// Synthetic fixture.");
                    File.WriteAllText(package,"{\"name\":\"sample-service\",\"productName\":\"Sample Service\"}");
                    string manifest;
                    Need(RuntimeIdentity.ProjectFromEntry(script,out manifest)=="Sample Service" && manifest=="sample-service","Synthetic local manifest resolution");
                } finally {
                    File.Delete(script);
                    File.Delete(package);
                    Directory.Delete(samples);
                }
                var testOwners=new Dictionary<int,Owner>{{123,owner}};
                var group=new List<BindingRow>{r,r6};
                Need(Ports.Plan(new[]{r},testOwners,group)[0].Block!=null,"Refuse partial app selection");
                var allowed=Ports.Plan(group,testOwners,group);
                Need(allowed.Count==1 && allowed[0].Block==null,"Group multiple rows by PID");
                Need(Ports.CheckFresh(allowed[0],owner,new List<BindingRow>{r,r6,new BindingRow{Port=4323,Pid=123,Address="127.0.0.1",Protocol="TCP"}})!=null,"Reject newly opened endpoint");
                Need(Ports.CheckFresh(allowed[0],new Owner{Start=2,Session=Ports.SessionId,Path=owner.Path},group)!=null,"Reject reused PID");
                // Real scanner check: strictly read-only. Does not start listeners or call Stop/Kill.
                var live=Ports.Scan();
                var testMap=live.Select(x=>x.Pid).Distinct().ToDictionary(x=>x,x=>Ports.ReadOwner(x,true));
                using(var f=new Dashboard(false)) {
                    f.SetRows(live,testMap);
                    f.CreateControl(); f.PerformLayout();
                    var grid=f.Controls[0].Controls.OfType<DataGridView>().Single();
                    Need(grid.Rows.Count==live.Count,"Read-only GUI row check");
                    Need(grid.SelectedRows.Count==0,"No implicit endpoint selection");
                    if(grid.Rows.Count>1){grid.Rows[0].Selected=true;grid.Rows[1].Selected=true;Need(grid.SelectedRows.Count==2,"GUI multi-selection");grid.ClearSelection();}
                    if(live.Count>1) {
                        f.SortBy(0);
                        Need((int)grid.Rows[0].Cells[0].Value==live.Max(x=>x.Port),"Numeric port sorting");
                        f.SortBy(7);
                        var lead=(BindingRow)grid.Rows[0].Tag;
                        Need(Ports.Assess(lead,testMap[lead.Pid]).Level==live.Max(x=>Ports.Assess(x,testMap[x.Pid]).Level),"Highest concern first");
                    }
                }
                File.WriteAllText(args[1],"PASS: batch selection, PID grouping, stale target refusal, runtime identity fixtures, native decoders, CSV safety, triage, sorting, stop guards and read-only GUI scan ("+live.Count+" endpoints). No process stopped."+Environment.NewLine);
                return 0;
            }catch(Exception e){File.WriteAllText(args[1],"FAIL: "+e);return 1;}
        }
        Application.Run(new Dashboard(true));return 0;
    }
}
