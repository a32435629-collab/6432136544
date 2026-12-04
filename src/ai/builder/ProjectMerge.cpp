#include "ai/builder/ProjectMerge.hpp"
#include "ai/builder/Json.hpp"
#include <chrono>
#include <cctype>
#include <fstream>
#include <set>
#include <sstream>
#include <system_error>
#include <utility>
namespace lulz::ai::builder {
namespace {
ProjectMergeReport failed(std::string message) { ProjectMergeReport r; r.error=std::move(message); return r; }
const std::string* str(const JsonValue& v,const std::string& k) { const auto* p=v.get(k); return p?p->string():nullptr; }
bool safeName(const std::string& s) {
 if(s.empty()||s.size()>80||s=="."||s=="..") return false;
 for(unsigned char c:s) if(!(std::isalnum(c)||c=='-'||c=='_'||c=='.')) return false;
 return true;
}
bool safePath(const std::string& s,std::filesystem::path& out) {
 if(s.empty()||s.size()>240) return false;
 auto p=std::filesystem::u8path(s);
 if(p.is_absolute()||p.has_root_name()||p.has_root_directory()) return false;
 for(const auto& part:p) { auto c=part.string(); if(c.empty()||c=="."||c==".."||c.find(':')!=std::string::npos) return false; }
 out=p.lexically_normal();
 return !out.empty() && *out.begin()!=".lulz-preservation-backups";
}
bool symlinkInPath(const std::filesystem::path& root,const std::filesystem::path& rel) {
 std::error_code ec; auto p=root;
 auto check=[&](const std::filesystem::path& q) {
  auto st=std::filesystem::symlink_status(q,ec);
  if(ec==std::errc::no_such_file_or_directory){ec.clear();return false;}
  if(ec)return true;
  return std::filesystem::is_symlink(st);
 };
 if(check(p))return true;
 for(const auto& c:rel){p/=c;if(check(p))return true;}
 return false;
}
}
ProjectMergeReport ProjectMerge::mergeFromJsonFile(const std::filesystem::path& file,const std::filesystem::path& target) const {
 std::ifstream in(file,std::ios::binary); if(!in)return failed("cannot open JSON input: "+file.string());
 std::ostringstream ss; ss<<in.rdbuf(); if(!in.good()&&!in.eof())return failed("failed reading JSON input");
 return mergeFromJson(ss.str(),target);
}
ProjectMergeReport ProjectMerge::mergeFromJson(const std::string& json,const std::filesystem::path& target) const {
 std::error_code ec; auto root=std::filesystem::absolute(target).lexically_normal();
 if(!std::filesystem::exists(root,ec)||ec||!std::filesystem::is_directory(root,ec)||ec)
  return failed("merge target must be an existing project directory");
 if(std::filesystem::is_symlink(std::filesystem::symlink_status(root,ec))||ec)
  return failed("merge target cannot be a symbolic link");
 JsonParser parser(json); auto parsed=parser.parse();
 if(!parsed.success)return failed("JSON parse error at byte "+std::to_string(parsed.errorOffset)+": "+parsed.error);
 if(!parsed.value.isObject())return failed("root JSON value must be an object");
 const auto* project=str(parsed.value,"project");
 if(!project||!safeName(*project))return failed("field 'project' must be a safe project name");
 const auto* fv=parsed.value.get("files"); const auto* files=fv?fv->array():nullptr;
 if(!files||files->empty())return failed("field 'files' must be a non-empty array");
 if(files->size()>2048)return failed("project exceeds maximum file-count limit");
 struct Item{std::filesystem::path path;std::string content;std::string operation;};
 std::vector<Item> pending; std::set<std::string> unique; std::size_t total=0;
 for(std::size_t i=0;i<files->size();++i){
  const auto& v=(*files)[i]; if(!v.isObject())return failed("files["+std::to_string(i)+"] must be an object");
  const auto* p=str(v,"path");const auto* c=str(v,"content");const auto* op=str(v,"operation");
  if(!p||!c)return failed("each file requires string fields 'path' and 'content'");
  const std::string operation=op?*op:"append";
  if(operation!="append"&&operation!="replace"&&operation!="create")
   return failed("unsupported operation for "+*p+": "+operation);
  std::filesystem::path rel;if(!safePath(*p,rel))return failed("unsafe or reserved path: "+*p);
  auto key=rel.generic_string();if(!unique.insert(key).second)return failed("duplicate output path: "+key);
  if(c->size()>8*1024*1024)return failed("file exceeds 8 MiB limit: "+key);
  if(c->size()>64*1024*1024-total)return failed("merge exceeds 64 MiB total content limit");
  total+=c->size();pending.push_back({std::move(rel),*c,operation});
 }
 // Preflight every path before the first write.
 for(const auto& f:pending){
  if(symlinkInPath(root,f.path))return failed("refusing symbolic-link path: "+f.path.string());
  auto dest=root/f.path;
  const bool exists=std::filesystem::exists(dest,ec);
  if(exists&&!std::filesystem::is_regular_file(dest,ec))
   return failed("destination is not a regular file: "+f.path.string());
  if(exists&&f.operation=="create")
   return failed("create operation refuses to overwrite existing file: "+f.path.string());
  if(ec)return failed("cannot inspect destination: "+ec.message());ec.clear();
 }
 auto tick=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
 auto backup=root/".lulz-preservation-backups"/("merge-"+std::to_string(tick));
 std::filesystem::create_directories(backup,ec);if(ec)return failed("cannot create backup directory: "+ec.message());
 ProjectMergeReport report;report.projectDirectory=root;report.backupDirectory=backup;
 for(const auto& f:pending){
  auto dest=root/f.path;bool existed=std::filesystem::exists(dest,ec);
  if(ec){report.error="cannot inspect destination: "+ec.message();return report;}
  std::filesystem::create_directories(dest.parent_path(),ec);
  if(ec){report.error="cannot create destination directory: "+ec.message();return report;}
  if(existed){
   auto b=backup/f.path;std::filesystem::create_directories(b.parent_path(),ec);
   if(ec||!std::filesystem::copy_file(dest,b,std::filesystem::copy_options::none,ec)||ec){
    report.error="failed to back up existing file: "+f.path.string();return report;
   }
  }
  std::string outputContent=f.content;
  if(existed&&f.operation=="append"){
   std::ifstream old(dest,std::ios::binary);
   if(!old){report.error="cannot read existing file for append: "+f.path.string();return report;}
   std::ostringstream oldContents;oldContents<<old.rdbuf();
   if(!old.good()&&!old.eof()){report.error="failed reading existing file: "+f.path.string();return report;}
   outputContent=oldContents.str();
   if(!outputContent.empty()&&!f.content.empty()&&outputContent.back()!='\\n'&&f.content.front()!='\\n')
    outputContent.push_back('\\n');
   outputContent+=f.content;
  }
  auto tmp=dest;tmp += ".lulz-merge-tmp";
  {std::ofstream out(tmp,std::ios::binary|std::ios::trunc);
   if(!out){report.error="cannot create temporary file: "+tmp.string();return report;}
   out.write(outputContent.data(),static_cast<std::streamsize>(outputContent.size()));out.flush();
   if(!out){report.error="failed writing temporary file: "+tmp.string();return report;}}
  if(existed){std::filesystem::remove(dest,ec);if(ec){std::filesystem::remove(tmp);report.error="cannot replace destination after backup: "+f.path.string();return report;}}
  std::filesystem::rename(tmp,dest,ec);
  if(ec){std::filesystem::remove(tmp);report.error="cannot finalize merged file: "+f.path.string()+" ("+ec.message()+")";return report;}
  if(existed)report.updatedFiles.push_back(f.path);else report.addedFiles.push_back(f.path);
 }
 report.success=true;return report;
}
}
