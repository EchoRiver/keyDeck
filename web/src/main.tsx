import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';
import { initTheme } from './theme';
import { initLanguage } from './i18n';

initTheme();
initLanguage();

class RecoveryBoundary extends React.Component<React.PropsWithChildren,{failed:boolean}> {
  state={failed:false};
  static getDerivedStateFromError(){return {failed:true};}
  render(){
    if(!this.state.failed)return this.props.children;
    return <main className="h-screen bg-slate-100 flex items-center justify-center p-6">
      <section className="max-w-md rounded-xl border bg-white p-6 shadow-sm space-y-4" role="alert">
        <h1 className="font-bold text-lg">KeyDeck 工作区发生异常</h1>
        <p className="text-sm leading-6 text-slate-600">当前会话已中断。重新加载后，请检查传输恢复中心，并核实未收到结果的远程操作。应用不会自动重新连接或重复执行命令。</p>
        <button className="kd-action primary" onClick={()=>window.location.reload()}>重新加载工作区</button>
      </section>
    </main>;
  }
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <RecoveryBoundary><App /></RecoveryBoundary>
  </React.StrictMode>
);
