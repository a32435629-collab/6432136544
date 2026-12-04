#include "ai/builder/BuilderAI.hpp"
#include "ai/builder/ProjectMerge.hpp"
#include <iostream>
#include <string>
int main(int argc,char** argv){
 if(argc<2||argc>6){
  std::cerr<<"LULZ Builder AI 0.9.2\n"
           <<"Usage: lulz_builder <project-or-analysis.json> [--out directory] [--force]\n"
           <<"       lulz_builder <changes.json> --merge existing-project-directory\n";return 2;
 }
 lulz::ai::builder::BuilderOptions options;std::string mergeDirectory;
 for(int i=2;i<argc;++i){std::string a=argv[i];
  if(a=="--force")options.overwrite=true;
  else if(a=="--out"&&i+1<argc)options.outputDirectory=argv[++i];
  else if(a=="--merge"&&i+1<argc)mergeDirectory=argv[++i];
  else{std::cerr<<"Unknown or incomplete option: "<<a<<'\n';return 2;}
 }
 if(!mergeDirectory.empty()){
  auto r=lulz::ai::builder::ProjectMerge{}.mergeFromJsonFile(argv[1],mergeDirectory);
  if(!r.success){std::cerr<<"Builder AI merge failed: "<<r.error<<'\n';return 1;}
  std::cout<<"Builder AI 0.9.2 - incremental merge\nProject: "<<r.projectDirectory.string()
           <<"\nAdded: "<<r.addedFiles.size()<<"\nUpdated: "<<r.updatedFiles.size()
           <<"\nBackups: "<<r.backupDirectory.string()<<'\n';
  for(const auto& p:r.addedFiles)std::cout<<"  + "<<p.string()<<'\n';
  for(const auto& p:r.updatedFiles)std::cout<<"  ~ "<<p.string()<<'\n';
  return 0;
 }
 auto r=lulz::ai::builder::BuilderAI{}.buildFromJsonFile(argv[1],options);
 if(!r.success){std::cerr<<"Builder AI failed: "<<r.error<<'\n';return 1;}
 std::cout<<"Builder AI 0.9.2\nProject: "<<r.projectName<<"\nOutput: "<<r.projectDirectory.string()
          <<"\nFiles created: "<<r.createdFiles.size()<<'\n';
 for(const auto& p:r.createdFiles)std::cout<<"  + "<<p.string()<<'\n';
 return 0;
}
