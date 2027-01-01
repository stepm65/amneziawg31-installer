# ---- 1.19: rating, comparison of periods, heat map. One answer for the panel and for the bot's report.
AN_DAYS = (7,30,90,365)


def an_sum(days):
    """Totals of several days. A lost check counts as lost availability, so loss is taken from the answered ones."""
    checks = sum(d['checks'] for d in days)
    replies = sum(d['replies'] for d in days)
    planned = min(checks-replies,sum(d['planned'] for d in days))
    timed = [d for d in days if d['avg'] is not None]
    weight = sum(d['replies'] for d in timed)
    loss = sum((d['loss'] or 0)*d['checks'] for d in days)-10000*(checks-replies)
    known = [d for d in days if d['breaks'] is not None]
    return dict(days=len(days),checks=checks,replies=replies,planned=planned,
                up=100*replies/(checks-planned) if checks>planned else None,
                avg=sum(d['avg']*d['replies'] for d in timed)/weight/100 if weight else None,
                loss=max(0,loss/replies/100) if replies else None,
                breaks=sum(d['breaks'] for d in known) if known else None,breakdays=len(known),
                downtime=sum(d['downtime'] for d in known) if known else None)


def an_fair(limit):
    """Where a round trip stops being good: the yellow of the panel (lat_bounds)."""
    return max(limit/2,min(100,limit*.75))


def an_score(total,limit,interval):
    """100 minus whole points for each reason; None while there is less than a day of checks."""
    if total['checks']*interval<86400 and total['days']<3 or total['up'] is None or total['breaks'] is None:
        return None,{}
    rate = total['breaks']*30/max(7,total['breakdays'])
    off = dict(up=min(60,(100-total['up'])*8),breaks=min(20,rate*2),loss=min(30,(total['loss'] or 0)*4),
               delay=min(20,max(0,(total['avg'] or 0)-an_fair(limit))/(limit-an_fair(limit))*10))
    off = {k:round(v) for k,v in off.items() if round(v)>0}
    return max(0,100-sum(off.values())),off


def an_worst(cells):
    """The hours of the day that are clearly slower than the rest: [from, to, average], or None."""
    hours = {}
    for _,hour,avg,_,_,replies in cells:
        if replies:
            total = hours.setdefault(hour,[0,0])
            total[0] += avg*replies
            total[1] += replies
    if len(hours)<12:
        return None
    means = {k:a/n for k,(a,n) in hours.items()}
    typical = sorted(means.values())[len(means)//2]
    slow = {k for k,v in means.items() if v>=typical*1.3 and v>=typical+10}
    peak = max(means,key=means.get)
    if peak not in slow or len(slow)>12:
        return None
    first = last = peak
    while (first-1)%24 in slow:
        first = (first-1)%24
    while (last+1)%24 in slow:
        last = (last+1)%24
    span = [(first+i)%24 for i in range((last-first)%24+1)]
    return [first,(last+1)%24,sum(hours[k][0] for k in span)/sum(hours[k][1] for k in span)]


def an_hours(con,key,target,now,offset):
    return [list(r) for r in con.execute(
        'SELECT ((at+?)/86400+3)%7,((at+?)%86400)/3600,AVG(avg),AVG(loss),COUNT(*),COUNT(avg) FROM link_view '
        'WHERE peer=? AND target=? AND at>? GROUP BY 1,2',(offset,offset,key,target,now-2592000))]


def analytics(con,data):
    """Quality of every client over the last days and over the same number of days before them. UTC days."""
    days,offset = data.get('days',30),data.get('offset',0)
    if type(days) is not int or days not in AN_DAYS or type(offset) is not int or abs(offset)>86400:
        raise ValueError('Invalid monitor window')
    now = int(_time.time())
    last = now//86400-(1 if data.get('finished') else 0)
    first = last-days+1
    done = con.execute("SELECT value FROM maintenance WHERE key='link_days'").fetchone()
    counted = con.execute("SELECT value FROM maintenance WHERE key='link_breaks'").fetchone()
    work = monitor_work(con,now,True)
    series = {(peer,target):number for number,peer,target in con.execute('SELECT id,peer,target FROM link_series')}
    clients = []
    hours = None
    for p in peer_rows(con):
        if not p['enabled']:
            continue
        key,number = diagnostic_key(p),series.get((diagnostic_key(p),p['ip']))
        active = json.loads(p['monitor'])
        cfg = active or json.loads(p['monitor_saved']) or MON_DEFAULT
        rules = monitor_policy(con) if cfg.get('inherit') else cfg
        interval,limit = cfg.get('interval',60),rules.get('rtt',200)
        history = {}
        for row in con.execute('SELECT d.day,d.checks,d.replies,d.avg,d.loss,d.planned,b.breaks,b.downtime FROM link_days d '
                               'LEFT JOIN link_breaks b ON b.series=d.series AND b.day=d.day WHERE d.series=? AND d.day BETWEEN ? AND ?',
                               (number,first-days,last)):
            history[row[0]] = dict(zip(('day','checks','replies','avg','loss','planned','breaks','downtime'),row))
        # Today, and a day that just ended, are not in the totals yet.
        for day in range(max(last-1,first),last+1):
            if number and (not done or day>int(done[0])):
                fresh = link_day(con,number,key,p['ip'],day)
                if fresh:
                    history[day] = dict(day=day,checks=fresh[0],replies=fresh[1],avg=fresh[2],loss=fresh[7],planned=fresh[8],breaks=None,downtime=None)
            if day in history and (not counted or day>int(counted[0])):
                found = day_breaks(con,key,p['ip'],day,work)
                if found:
                    history[day].update(breaks=found[0],downtime=found[1])
        current,previous = an_sum([d for k,d in history.items() if k>=first]),an_sum([d for k,d in history.items() if k<first])
        score,off = an_score(current,limit,interval)
        before,_ = an_score(previous,limit,interval)
        item = dict(name=p['name'],group=p['group_name'],ip=p['ip'],active=bool(active),limit=limit,score=score,off=off,now=current,
                    before=previous,former=before)
        if data.get('heat'):
            item['days'] = [[d['day'],None if d['avg'] is None else d['avg']/100,an_sum([d])['loss'],
                             an_sum([d])['up'],d['checks'],d['replies']] for k,d in sorted(history.items()) if k>=first]
        if data.get('worst') and score is not None and off.get('delay',0)+off.get('loss',0)>=5:
            item['worst'] = an_worst(an_hours(con,key,p['ip'],now,offset))
        if data.get('name')==p['name']:
            cells = an_hours(con,key,p['ip'],now,offset)
            hours = dict(name=p['name'],cells=cells,worst=an_worst(cells))
        clients.append(item)
    return dict(first=first,last=last,days=days,clients=clients,hours=hours)
