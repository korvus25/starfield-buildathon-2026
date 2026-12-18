"""Private Exposure dispatch. Start the next stage only after ATLAS tags acceptance."""
import concurrent.futures
import os
from pathlib import Path
import subprocess
import sys
import time

root = Path(__file__).resolve().parents[1]
repo = root / 'band-work/result'
logs = root / 'band-work/checks' / ('private-run-' + str(int(time.time())))
logs.mkdir()
threads = dict(atlas='01a28395-f468-7751-babe-08cd270d93c7', forge='01a2850c-ce03-74d1-9acc-681fd4556e0d', nova='01a28395-5f7d-7952-8d3a-9104647ec04b', sentinel='01a2850d-d933-7c42-9af8-f1e8dc0b16b9')
env = dict(os.environ, PATH='/Applications/Docker.app/Contents/Resources/bin:' + os.environ['PATH'], PLAYWRIGHT_BROWSERS_PATH=str(root.parent / 'playwright'))

def git(*args):
    return subprocess.check_output(['git', *args], cwd=repo, text=True).strip()

def seat(name, task):
    log = logs / f'{time.time_ns()}-{name}.log'
    with log.open('w') as stream:
        subprocess.run(['codex','-a','never','-s','workspace-write','exec','-m','gpt-6-luna','-c','model_reasoning_effort="low"','resume',threads[name],task+' Private only. No room posts. Commit only your files.'],cwd=root,stdout=stream,stderr=subprocess.STDOUT,check=True)
    return log

def run(stage):
    path = f'stage-{stage}'
    base = git('rev-parse',f'stage-{stage-1}-accepted^{{commit}}')
    brief = f'Exposure {path}. Read starfield-buildathon-2026/challenges/exposure/spec/{path}.md. Work only in band-work/result/{path}. '
    if not (repo/path).exists():
        seat('atlas', brief + f'Initialize {path} from {base} stage-{stage-1}. Commit baseline and design/interfaces in DESIGN.md. FORGE owns API/domain/store, NOVA planner/dashboard/bench, SENTINEL tests. Private runner dispatches workers then returns evidence to you. Stop after baseline.')
    if not git('ls-files',path+'/Dockerfile'):
        raise RuntimeError('Missing committed stage baseline')
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        jobs = [pool.submit(seat,name,brief+'Read DESIGN.md. '+assignment) for name,assignment in [('forge','Implement API, domain, persistence and upgrades. Coordinate planner interface through DESIGN.md.'),('nova','Implement planner, dashboard and benchmark changes. Use DESIGN.md contracts.'),('sentinel','Develop independent acceptance tests in tests/ for the current spec.')]]
        for job in jobs:
            job.result()
    harness = root / 'starfield-buildathon-2026'
    for attempt in range(3):
        rev = git('rev-parse','HEAD')
        out = logs / f'{path}-{attempt}'
        command = [str(harness/'.venv/bin/python'),'-m','harness','run','--track','exposure','--repo',str(repo),'--stage',str(stage),'--mode','isolated','--out',str(out)]
        with (logs/f'{path}-{attempt}.log').open('w') as stream:
            subprocess.run(command,cwd=harness,env=env,stdout=stream,stderr=subprocess.STDOUT)
        verdict = seat('sentinel',brief+f'Review integrated {rev}, run feasible independent checks; inspect {out}/report.json. Return private verdict and specific blockers.')
        seat('atlas',brief+f'Integrate/review {rev}. Evidence {out}/report.json and {verdict}. If requirements met, tag {path}-accepted. Otherwise fix integration blockers, commit and return for recheck. Do not start next stage yourself.')
        if f'{path}-accepted' in git('tag','--list').splitlines():
            if git('rev-parse',f'{path}-accepted^{{commit}}') == rev and git('rev-parse','HEAD') == rev:
                return
            raise RuntimeError('Acceptance tag requires verification on its exact revision')
    raise RuntimeError('Review still blocked; inspect private logs')

for stage in (3,4):
    run(stage)
