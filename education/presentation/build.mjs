import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const modules = process.env.RUNTIME_NODE_MODULES;
if (!modules) throw new Error('Set RUNTIME_NODE_MODULES to the bundled Node package directory');
const { Presentation, PresentationFile } = await import(pathToFileURL(path.join(
  modules, '@oai/artifact-tool/dist/artifact_tool.mjs'
)).href);
const draft = process.argv[2] ?? 'build/part11/slides';
const folder = 'education/presentation';
const evidence = 'evidence/test-reports';
const read = async (file) => JSON.parse(await fs.readFile(file, 'utf8'));
const plan = await read(folder + '/slide-data.json');
const metric = (await read(evidence + '/holdout-results.json')).metrics;
const coverage = await read(evidence + '/python-coverage.json');
const native = await read(evidence + '/native-coverage.json');
const perf = await read(evidence + '/performance.json');
const reverse = await Promise.all(['debug', 'release'].map(name => read('evidence/re/worksheet-' + name + '.json')));
const pe = await read('tests/fixtures/pe/manifest.json');
const deck = Presentation.create({slideSize:{width:1280,height:720}});
const c={ink:'#102B3B',muted:'#395969',light:'#EDF5F4',teal:'#007D76',white:'#FFFFFF',line:'#C5DAD7'};
const noLine={fill:'none',width:0,style:'solid'};

function text(slide,name,value,x,y,w,h,size,options={}) {
  const shape=slide.shapes.add({name,geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:noLine});
  const {color=c.ink,bold=false,align='left'}=options;
  shape.text=value;
  shape.text.style={fontFamily:'Arial',fontSize:size+'pt',color,bold,alignment:align,verticalAlignment:'middle'};
  return shape;
}
function rect(slide,name,x,y,w,h,fill) {
  return slide.shapes.add({name,geometry:'rect',position:{left:x,top:y,width:w,height:h},fill,line:noLine});
}
function statements(slide, values, start=235, width=1080) {
  values.forEach((line,i)=>{
    const y=start+i*94;
    rect(slide,'point-'+i,78,y+24,7,26,c.teal);
    text(slide,'statement-'+i,line.replace(' | ','   /   '),101,y,width,74,21);
  });
}
function table(slide,headers,rows,widths) {
  const start=78;
  let y=230;
  [headers,...rows].forEach((row,i)=>{
    rect(slide,'table-band-'+i,start,y,widths.reduce((a,b)=>a+b),56,i===0?c.ink:(i%2?c.light:c.white));
    let x=start;
    row.forEach((value,j)=>{
      text(slide,'table-'+i+'-'+j,String(value),x+10,y+3,widths[j]-20,50,i===0?14:17,
        {bold:i===0||j===0,color:i===0?c.white:c.ink,align:j?'right':'left'});
      x+=widths[j];
    });
    y+=58;
  });
}
function bars(slide, rows, max, suffix) {
  rows.forEach(([label,value],i)=>{
    const y=238+78*i;
    text(slide,'bar-label-'+i,label,74,y,330,48,18);
    rect(slide,'bar-scale-'+i,410,y+7,610,34,c.light);
    rect(slide,'measured-value-'+i,410,y+7,610*value/max,34,c.teal);
    text(slide,'bar-value-'+i,value.toLocaleString('en-US')+suffix,1026,y,142,48,18,{bold:true,align:'right'});
  });
}
async function optionalReport(slide) {
  try {
    const buffer=await fs.readFile('evidence/demo/screenshots/report-overview.png');
    slide.images.add({blob:buffer.buffer.slice(buffer.byteOffset,buffer.byteOffset+buffer.byteLength),
      contentType:'image/png',alt:'Actual Edge render of the classroom report',fit:'contain',
      position:{left:675,top:218,width:490,height:340}});
  } catch (err) { if(err.code!=='ENOENT') throw err; }
}

for (const [n,[title,subtitle,lines,note,source,format]] of plan.entries()) {
  const slide = deck.slides.add();
  slide.speakerNotes.text=[
    {runs:[{run:'Notes',style:{bold:true}}]},
    {bullet:true,runs:[{run:note}]},
    {runs:[]},{runs:[]},
    {runs:[{run:'Sources',style:{bold:true}}]},
    {bullet:true,runs:[{run:source}]},
  ];
  if(n===0) {
    slide.background.fill=c.ink;
    rect(slide,'accent',76,126,12,418,'#39CABE');
    text(slide,'Title',title,105,156,1070,205,48,{bold:true,color:c.white});
    text(slide,'Subtitle',subtitle,108,382,1060,76,25,{color:'#A6E3DD'});
    text(slide,'scope',lines[0],110,495,900,42,17,{color:c.white});
    continue;
  }
  slide.background.fill=c.white;
  rect(slide,'top-edge',0,0,1280,12,c.teal);
  text(slide,'Title',title,75,65,1150,70,title.length>52?29:34,{bold:true});
  text(slide,'Subtitle',subtitle,75,140,1140,45,18,{color:c.muted});
  if (format==='flow') {
    lines.forEach((label,i)=>{
      const x=77+i*286;
      rect(slide,'stage-'+i,x,295,243,112,i===1?c.teal:c.ink);
      text(slide,'stage-label-'+i,label,x+8,312,227,76,19,{color:c.white,bold:true,align:'center'});
      if(i<3) text(slide,'flow-direction-'+i,'›',x+246,307,38,74,27,{color:c.teal,align:'center'});
    });
  } else if(format==='re') {
    const totals=reverse.map(record=>{
      const fn=record.ghidra.functions;
      const count=(selector)=>fn.reduce((acc,one)=>acc+selector(one).length,0);
      const artifact=pe.artifacts.find(row=>row.artifact_id===record.artifact_id);
      return [record.configuration,artifact.size_bytes.toLocaleString('en-US'),record.ghidra.function_count,
        count(x=>x.instructions),count(x=>x.cfg.nodes),count(x=>x.cfg.edges)];
    });
    table(slide,['Build','Bytes','Functions','Selected instr.','Blocks','CFG edges'],totals,[185,170,165,220,165,180]);
    text(slide,'selection','lab_sum, lab_grade, lab_valid_tag, lab_evaluate',80,432,1045,50,18,{color:c.muted});
  } else if(format==='holdout') {
    const rows=[['YARA-X files','file'],['Sigma events','event'],['Correlation cases','correlation-case']]
      .map(([name,key])=>[name,...['cases','tp','tn','fp','fn','expected_ambiguous'].map(k=>metric[key][k])]);
    table(slide,['Evaluation unit','Cases','TP','TN','FP','FN','Ambiguous'],rows,[300,120,120,120,120,120,190]);
    text(slide,'holdout-limit','Three synthetic evaluation units. Eligible binary outcomes exclude expected ambiguity.',
      78,492,1130,65,17,{color:c.muted});
  } else if(format==='coverage') {
    bars(slide,[['Python statements',+coverage.totals.percent_statements_covered.toFixed(2)],
      ['Python branches',+coverage.totals.percent_branches_covered.toFixed(2)],
      ['Windows C++ lines',+(100*native.line_hits/native.line_total).toFixed(2)]],100,'%');
    text(slide,'coverage-limit','Python 2,015/2,943 statements and 758/1,306 branches. Windows native 476/547 lines.',
      78,500,1130,60,17,{color:c.muted});
  } else if(format==='performance') {
    const names=[['YARA-X','yara-scan'],['Sigma','sigma-evaluate'],['Timeline','timeline-build'],['JSON and HTML','case-report-json-html']];
    bars(slide,names.map(([label,key])=>[label,Math.round(perf.samples.find(x=>x.operation===key).median_s*1000)]),1500,' ms');
    text(slide,'supply-chain','12 operations, three runs each. Peak memory unavailable. CycloneDX 1.6 covers 53 Python packages.',
      78,568,1140,55,15,{color:c.muted});
  } else if(format==='report') {
    statements(slide,lines,224,522);
    await optionalReport(slide);
  } else {
    statements(slide,lines);
  }
  text(slide,'source',source,78,650,1130,26,11,{color:c.muted});
}
await fs.mkdir(draft,{recursive:true});
for(const [index,slide] of deck.slides.items.entries()) {
  const png=await deck.export({slide,format:'png',scale:1});
  await fs.writeFile(path.join(draft,'slide-'+String(index+1).padStart(2,'0')+'.png'),new Uint8Array(await png.arrayBuffer()));
}
const file=await PresentationFile.exportPptx(deck);
await file.save(path.join(draft,'defensive-rootkit-lab.pptx'));
console.log('Rendered and exported '+deck.slides.items.length+' slides.');

