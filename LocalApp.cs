using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using System.Drawing;
using System.Diagnostics;
using System.Text.RegularExpressions;

public class LocalApp {
 const int Port = 3197;
 static string Root = AppDomain.CurrentDomain.BaseDirectory;
 static string Data = Path.Combine(Root, "native-data");
 static string Admin = "pro gamers", AdminPassword = "";
 static readonly object Gate = new object();
 static readonly Dictionary<string, Session> Sessions = new Dictionary<string, Session>();
 static readonly Dictionary<string, int> Attempts = new Dictionary<string, int>();
 static DateTime Reset = DateTime.UtcNow.AddMinutes(15);
 static List<User> Users = new List<User>();
 static List<Content> Catalog = new List<Content>();
 static Dictionary<string,string> Media = new Dictionary<string,string>();
 static TcpListener Listener;
 static volatile bool Running;
 public class User { public string username {get;set;} public string salt {get;set;} public string hash {get;set;} public List<int> starred {get;set;} public string joined {get;set;} }
 public class Content { public int id {get;set;} public string title {get;set;} public string type {get;set;} public string[] languages {get;set;} public string[] tags {get;set;} public string image {get;set;} public string description {get;set;} }
 public class Session { public string name; public bool admin; public DateTime expiry; }
 static JavaScriptSerializer Json() { var j=new JavaScriptSerializer();j.MaxJsonLength=10000000;return j; }
 static string RandomHex(int length) { var b=new byte[length];using(var r=RandomNumberGenerator.Create())r.GetBytes(b);return BitConverter.ToString(b).Replace("-","").ToLowerInvariant(); }
 static string Hash(string password,string salt) {
   byte[] sb=Encoding.UTF8.GetBytes(salt);
   using(var k=new Rfc2898DeriveBytes(password,sb,120000,HashAlgorithmName.SHA256))return Convert.ToBase64String(k.GetBytes(32));
 }
 static bool Equal(string a,string b) { if(a==null||b==null||a.Length!=b.Length)return false;int d=0;for(int i=0;i<a.Length;i++)d|=a[i]^b[i];return d==0; }
 static string Key(string s) { return (s??"").Trim().ToLowerInvariant(); }
 static void Save() {
   File.WriteAllText(Path.Combine(Data,"users.json"),Json().Serialize(Users));
   File.WriteAllText(Path.Combine(Data,"media.json"),Json().Serialize(Media));
   File.WriteAllText(Path.Combine(Data,"catalog.json"),Json().Serialize(Catalog));
 }
 static void Load() {
   string env=Path.Combine(Root,".env");
   if(File.Exists(env))foreach(string l in File.ReadAllLines(env)) {
     int p=l.IndexOf('=');if(p<0)continue;
     if(l.Substring(0,p)=="ADMIN_USERNAME")Admin=l.Substring(p+1).Trim();
     if(l.Substring(0,p)=="ADMIN_PASSWORD")AdminPassword=l.Substring(p+1).Trim();
   }
   if(String.IsNullOrEmpty(AdminPassword))throw new Exception("Set ADMIN_PASSWORD in .env first.");
   Directory.CreateDirectory(Data);
   string u=Path.Combine(Data,"users.json"),m=Path.Combine(Data,"media.json");
   if(File.Exists(u))Users=Json().Deserialize<List<User>>(File.ReadAllText(u));
   if(File.Exists(m))Media=Json().Deserialize<Dictionary<string,string>>(File.ReadAllText(m));
   string catalog=Path.Combine(Data,"catalog.json");
   if(File.Exists(catalog))Catalog=Json().Deserialize<List<Content>>(File.ReadAllText(catalog));
 }
 static int MaxId() { int max=12;foreach(Content c in Catalog)if(c.id>max)max=c.id;return max; }
 static bool ValidUrl(string value) {
   Uri u;return value.Length<=2048&&Uri.TryCreate(value,UriKind.Absolute,out u)&&(u.Scheme=="http"||u.Scheme=="https")&&String.IsNullOrEmpty(u.UserInfo);
 }
 static object Public(User u) { return new {username=u.username,role="viewer",starred=u.starred,joined=u.joined}; }
 static object AdminUser() { return new {username=Admin,role="admin",starred=new int[0]}; }
 static User Find(string name) { return Users.Find(delegate(User u){return Key(u.username)==Key(name);}); }
 static string Field(Dictionary<string,object> b,string k) { object v;return b.TryGetValue(k,out v)&&v!=null?Convert.ToString(v):""; }
 static void Reply(NetworkStream stream,int status,object value,string cookie) {
   byte[] b=Encoding.UTF8.GetBytes(Json().Serialize(value));Send(stream,status,"application/json; charset=utf-8",b,cookie);
 }
 static void Send(NetworkStream s,int status,string type,byte[] body,string cookie) {
   string reason=status==200?"OK":status==201?"Created":status==400?"Bad Request":status==401?"Unauthorized":status==403?"Forbidden":status==404?"Not Found":status==409?"Conflict":"Too Many Requests";
   string h="HTTP/1.1 "+status+" "+reason+"\r\nContent-Type: "+type+"\r\nContent-Length: "+body.Length+"\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n";
   if(cookie!=null)h+="Set-Cookie: "+cookie+"\r\n";
   byte[] head=Encoding.ASCII.GetBytes(h+"\r\n");s.Write(head,0,head.Length);s.Write(body,0,body.Length);
 }
 static string Cookie(Dictionary<string,string> h) {
   string v;if(!h.TryGetValue("cookie",out v))return "";
   foreach(string p in v.Split(';')) {string x=p.Trim();if(x.StartsWith("pga_session="))return x.Substring(12);}
   return "";
 }
 static string NewSession(string name,bool admin) {
   string t=RandomHex(32);Sessions[t]=new Session{name=name,admin=admin,expiry=DateTime.UtcNow.AddHours(12)};
   return "pga_session="+t+"; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200";
 }
 static void Error(NetworkStream s,int code,string message) { Reply(s,code,new {error=message},null); }
 static bool Authorized(Dictionary<string,string> h,bool adminOnly) {
   lock(Gate) {Session s;return Sessions.TryGetValue(Cookie(h),out s)&&s.expiry>DateTime.UtcNow&&(!adminOnly||s.admin);}
 }
 static void Upload(NetworkStream s,Dictionary<string,string> h,string host) {
   if(!Authorized(h,true)){Error(s,403,"Admin access required.");return;}
   string marker,origin,ct,length;
   if(!h.TryGetValue("x-pga-request",out marker)||marker!="1"||(h.TryGetValue("origin",out origin)&&origin!="http://"+host)||!h.TryGetValue("content-type",out ct)||!h.TryGetValue("content-length",out length)){Error(s,403,"Request rejected.");return;}
   string ext=ct=="video/mp4"?"mp4":ct=="video/webm"?"webm":ct=="video/ogg"?"ogv":"";
   long size;if(ext==""||!Int64.TryParse(length,out size)||size<=0||size>500L*1024*1024){Error(s,400,"Use an MP4, WebM or Ogg video up to 500 MB.");return;}
   string folder=Path.Combine(Data,"media-files");Directory.CreateDirectory(folder);
   string name=RandomHex(16)+"."+ext, file=Path.Combine(folder,name), temp=file+".part";
   try {
     using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
       byte[] buf=new byte[65536];long left=size;
       while(left>0){int n=s.Read(buf,0,(int)Math.Min(buf.Length,left));if(n<=0)throw new EndOfStreamException();f.Write(buf,0,n);left-=n;}
     }
     File.Move(temp,file);Reply(s,201,new {url="http://127.0.0.1:"+Port+"/media/"+name},null);
   } catch {if(File.Exists(temp))File.Delete(temp);throw;}
 }
 static void ServeMedia(NetworkStream s,Dictionary<string,string> h,string name) {
   if(!Authorized(h,false)){Error(s,401,"Please sign in.");return;}
   if(!Regex.IsMatch(name,@"^[a-f0-9]{32}\.(mp4|webm|ogv)$")){Error(s,404,"Not found.");return;}
   string file=Path.Combine(Data,"media-files",name);if(!File.Exists(file)){Error(s,404,"Not found.");return;}
   using(var f=File.OpenRead(file)) {
     long total=f.Length,start=0,end=total-1;bool partial=false;string range;
     if(h.TryGetValue("range",out range)) {
       var m=Regex.Match(range,@"^bytes=(\d*)-(\d*)$");long a,b;
       if(!m.Success||total==0){Error(s,400,"Invalid range.");return;}
       if(m.Groups[1].Value==""){if(!Int64.TryParse(m.Groups[2].Value,out b)||b<=0){Error(s,400,"Invalid range.");return;}start=Math.Max(0,total-b);}
       else {if(!Int64.TryParse(m.Groups[1].Value,out a)){Error(s,400,"Invalid range.");return;}start=a;if(m.Groups[2].Value!=""&&Int64.TryParse(m.Groups[2].Value,out b))end=Math.Min(end,b);}
       if(start<0||start>end||start>=total){Error(s,400,"Invalid range.");return;}partial=true;
     }
     string type=name.EndsWith(".mp4")?"video/mp4":name.EndsWith(".webm")?"video/webm":"video/ogg";
     long count=end-start+1;
     string header="HTTP/1.1 "+(partial?"206 Partial Content":"200 OK")+"\r\nContent-Type: "+type+"\r\nContent-Length: "+count+"\r\nAccept-Ranges: bytes\r\nX-Content-Type-Options: nosniff\r\nCache-Control: private, no-store\r\nConnection: close\r\n";
     if(partial)header+="Content-Range: bytes "+start+"-"+end+"/"+total+"\r\n";
     byte[] head=Encoding.ASCII.GetBytes(header+"\r\n");s.Write(head,0,head.Length);f.Position=start;
     byte[] buf=new byte[65536];while(count>0){int n=f.Read(buf,0,(int)Math.Min(buf.Length,count));if(n<=0)break;s.Write(buf,0,n);count-=n;}
   }
 }
 static void Handle(TcpClient client) {
   using(client)try {
     client.ReceiveTimeout=7000;client.SendTimeout=10000;
     using(NetworkStream s=client.GetStream()) {
       var bytes=new List<byte>();int c;
       while(bytes.Count<32768 && (c=s.ReadByte())!=-1) {
         bytes.Add((byte)c);int n=bytes.Count;
         if(n>=4&&bytes[n-4]==13&&bytes[n-3]==10&&bytes[n-2]==13&&bytes[n-1]==10)break;
       }
       string[] lines=Encoding.ASCII.GetString(bytes.ToArray()).Split(new string[]{"\r\n"},StringSplitOptions.None);
       string[] req=lines[0].Split(' ');if(req.Length<2)return;
       string method=req[0],path=req[1].Split('?')[0];var h=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
       for(int i=1;i<lines.Length;i++){int p=lines[i].IndexOf(':');if(p>0)h[lines[i].Substring(0,p)]=lines[i].Substring(p+1).Trim();}
       string host;if(!h.TryGetValue("host",out host)||!(host=="127.0.0.1:"+Port||host=="localhost:"+Port)){Error(s,403,"Local host required.");return;}
       if(method=="POST"&&path=="/api/admin/upload"){Upload(s,h,host);return;}
       if(method=="GET"&&path.StartsWith("/media/")){ServeMedia(s,h,path.Substring(7));return;}
       if(method=="GET"&&(path=="/"||path=="/index.html")) {
         string page=Path.Combine(Root,"public","index.html");if(!File.Exists(page))page=Path.Combine(Root,"index.html");
         Send(s,200,"text/html; charset=utf-8",File.ReadAllBytes(page),null);return;
       }
       if(path=="/favicon.ico"){Send(s,200,"image/x-icon",new byte[0],null);return;}
       if(!path.StartsWith("/api/")){Error(s,404,"Not found.");return;}
       if(method!="GET") {
         string marker,ct,origin;
         if(!h.TryGetValue("x-pga-request",out marker)||marker!="1"||!h.TryGetValue("content-type",out ct)||!ct.StartsWith("application/json")){Error(s,403,"Request rejected.");return;}
         if(h.TryGetValue("origin",out origin)&&origin!="http://"+host){Error(s,403,"Request rejected.");return;}
       }
       int len=0;string length;if(h.TryGetValue("content-length",out length))Int32.TryParse(length,out len);
       if(len<0||len>16384){Error(s,400,"Invalid request.");return;}
       byte[] body=new byte[len];int off=0;while(off<len){int n=s.Read(body,off,len-off);if(n<=0)return;off+=n;}
       Dictionary<string,object> b=new Dictionary<string,object>();
       if(len>0)b=Json().Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(body))??b;
       lock(Gate) {
         string token=Cookie(h);Session session=null;
         if(Sessions.ContainsKey(token)){session=Sessions[token];if(session.expiry<DateTime.UtcNow){Sessions.Remove(token);session=null;}}
         User viewer=session!=null&&!session.admin?Find(session.name):null;
         bool admin=session!=null&&session.admin;
         if(path=="/api/session"&&method=="GET"){Reply(s,200,new {user=admin?AdminUser():viewer!=null?Public(viewer):null},null);return;}
         if((path=="/api/auth/login"||path=="/api/auth/signup")&&method=="POST") {
           if(DateTime.UtcNow>Reset){Attempts.Clear();Reset=DateTime.UtcNow.AddMinutes(15);}
           int tries=Attempts.ContainsKey("local")?Attempts["local"]:0;Attempts["local"]=++tries;
           if(tries>100){Error(s,429,"Too many attempts. Try again later.");return;}
           string name=Field(b,"username").Trim(),password=Field(b,"password");bool wantAdmin=Field(b,"role")=="admin";
           if(name.Length>32||password.Length>128){Error(s,400,"Invalid username or password length.");return;}
           if(path=="/api/auth/signup") {
             if(wantAdmin){Error(s,403,"Admin registration is disabled.");return;}
             if(name.Length<3||password.Length<8){Error(s,400,"Use a username of at least 3 characters and a password of at least 8 characters.");return;}
             if(Key(name)==Key(Admin)||Find(name)!=null){Error(s,409,"That username is unavailable.");return;}
             string salt=RandomHex(16);var u=new User{username=name,salt=salt,hash=Hash(password,salt),starred=new List<int>(),joined=DateTime.UtcNow.ToString("o")};
             Users.Add(u);Save();Reply(s,201,new {user=Public(u)},NewSession(name,false));return;
           }
           if(wantAdmin) {
             if(Key(name)!=Key(Admin)||!Equal(password,AdminPassword)){Error(s,401,"Incorrect username or password.");return;}
             Reply(s,200,new {user=AdminUser()},NewSession(Admin,true));return;
           }
           User u2=Find(name);if(u2==null||!Equal(Hash(password,u2.salt),u2.hash)){Error(s,401,"Incorrect username or password.");return;}
           Reply(s,200,new {user=Public(u2)},NewSession(name,false));return;
         }
         if(path=="/api/auth/logout"&&method=="POST"){Sessions.Remove(token);Reply(s,200,new {ok=true},"pga_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");return;}
         if(!admin&&viewer==null){Error(s,401,"Please sign in.");return;}
         if(path=="/api/media"&&method=="GET"){Reply(s,200,new {media=Media},null);return;}
         if(path=="/api/catalog"&&method=="GET"){Reply(s,200,new {items=Catalog},null);return;}
         if(path=="/api/starred"&&method=="PUT") {
           if(viewer==null){Error(s,403,"Viewer account required.");return;}
           var arr=b.ContainsKey("starred")?b["starred"] as System.Collections.IList:null;if(arr==null){Error(s,400,"Invalid list.");return;}
           var list=new List<int>();foreach(object x in arr){int id;if(Int32.TryParse(Convert.ToString(x),out id)&&id>=1&&id<=MaxId()&&!list.Contains(id))list.Add(id);}
           viewer.starred=list;Save();Reply(s,200,new {starred=list},null);return;
         }
         if(path.StartsWith("/api/admin/")) {
           if(!admin){Error(s,403,"Admin access required.");return;}
           if(path=="/api/admin/content"&&method=="POST") {
             string title=Field(b,"title").Trim(),type=Field(b,"type"),lang=Field(b,"lang"),poster=Field(b,"poster").Trim(),video=Field(b,"url").Trim(),description=Field(b,"description").Trim();
             if(title.Length<1||title.Length>120||(type!="Movie"&&type!="Series")||(lang!="ta"&&lang!="en")||description.Length>500||!ValidUrl(video)||(poster!=""&&!ValidUrl(poster))||Catalog.Count>=1000) {Error(s,400,"Check the title, language and direct video URL.");return;}
             int id=MaxId()+1;
             var item=new Content{id=id,title=title,type=type,languages=new string[]{lang},tags=new string[0],image=poster,description=description};
             Catalog.Add(item);Media[id+":"+lang]=video;Save();
             Reply(s,201,new {item=item,media=Media},null);return;
           }
           if(path=="/api/admin/users"&&method=="GET") {
             var list=new List<object>();foreach(User u in Users)list.Add(new {username=u.username,joined=u.joined});
             Reply(s,200,new {users=list},null);return;
           }
           if(path=="/api/admin/media"&&method=="PUT") {
             int id;string lang=Field(b,"lang"),url=Field(b,"url");
             if(!Int32.TryParse(Field(b,"id"),out id)||id<1||id>MaxId()||(lang!="ta"&&lang!="en")){Error(s,400,"Invalid title or language.");return;}
             string k=id+":"+lang;if(url=="")Media.Remove(k);
             else {Uri uri;if(!Uri.TryCreate(url,UriKind.Absolute,out uri)||(uri.Scheme!="https"&&uri.Scheme!="http")||!String.IsNullOrEmpty(uri.UserInfo)||url.Length>2048){Error(s,400,"Enter a valid video URL.");return;}Media[k]=url;}
             Save();Reply(s,200,new {media=Media},null);return;
           }
         }
         Error(s,404,"Not found.");
       }
     }
   }catch(Exception) {}
 }
 static void Accept() {
   while(Running)try {var c=Listener.AcceptTcpClient();ThreadPool.QueueUserWorkItem(delegate(object o){Handle((TcpClient)o);},c);}catch {if(!Running)break;}
 }
 [STAThread] public static void Main() {
   Application.EnableVisualStyles();
   try {
     Load();Listener=new TcpListener(IPAddress.Loopback,Port);Listener.Start();Running=true;
     var thread=new Thread(Accept);thread.IsBackground=true;thread.Start();
     var form=new Form();form.Text="Pro Gamers Anime Local Server";form.ClientSize=new Size(440,175);form.StartPosition=FormStartPosition.CenterScreen;
     form.BackColor=Color.FromArgb(19,19,25);form.ForeColor=Color.FromArgb(245,218,151);
     var label=new Label();label.Text="Pro Gamers Anime is running\r\nhttp://127.0.0.1:"+Port+"/";label.AutoSize=false;label.Location=new Point(20,20);label.Size=new Size(400,65);label.Font=new Font("Segoe UI",13);form.Controls.Add(label);
     var button=new Button();button.Text="Open app";button.Location=new Point(20,100);button.Size=new Size(130,35);button.Click+=delegate {try{Process.Start("http://127.0.0.1:"+Port+"/");}catch{}};form.Controls.Add(button);
     var close=new Button();close.Text="Stop server";close.Location=new Point(160,100);close.Size=new Size(130,35);close.Click+=delegate {form.Close();};form.Controls.Add(close);
     form.FormClosed+=delegate {Running=false;Listener.Stop();};
     Application.Run(form);
   }catch(Exception e){MessageBox.Show(e.Message,"Pro Gamers Anime Local Server");}
 }
}
