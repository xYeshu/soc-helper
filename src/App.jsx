import React, { useState, useMemo, useEffect } from 'react';
import Fuse from 'fuse.js';
import { 
  Search, Shield, Fingerprint, Activity, Terminal, Crosshair, 
  Copy, X, Check, Star, Filter, Database, BookOpen, AlertCircle
} from 'lucide-react';
import { queries } from './data/queries';
import { eventIds } from './data/eventIds';
import './index.css';

// Syntax highlighting helper
const highlightCode = (code) => {
  return code
    .replace(/\b(AND|OR|NOT|stats|top|rare|accountname|sourceaddress|destinationaddress|destinationport|direction|baseeventid|eventoutcome|resourcegroupname|deviceaction|processpath|processname|processhash|country|srccountry|useragent|transactionstring1|bytesout|distinctcount|sum|count|by|as)\b/g, '<span class="token keyword">$1</span>')
    .replace(/(".*?")/g, '<span class="token string">$1</span>')
    .replace(/(\{\{.*?\}\})/g, '<span class="token variable">$1</span>')
    .replace(/(\|)/g, '<span class="token operator">$1</span>');
};

const QueryCard = ({ query, onClick, isFav, toggleFav }) => (
  <div className="query-card" onClick={() => onClick(query)}>
    <div className="query-card-header">
      <h3 className="query-title">{query.name}</h3>
      <button 
        className={`fav-btn ${isFav ? 'active' : ''}`} 
        onClick={(e) => { e.stopPropagation(); toggleFav(query.id); }}
        title="Favorite Query"
      >
        <Star size={18} fill={isFav ? "currentColor" : "none"} />
      </button>
    </div>
    
    <div className="tag-list">
      <span className="tag tag-source">{query.logSource}</span>
      <span className="tag tag-usecase">{query.useCase}</span>
      <span className="tag tag-level">{query.analystLevel}</span>
    </div>
    
    <p className="query-desc">{query.description}</p>
    
    <div className="query-footer">
      <span className="text-xs text-muted font-mono">{query.category}</span>
      <span className="text-xs text-muted">Click to preview</span>
    </div>
  </div>
);

const EventIdCard = ({ event, onClick }) => (
  <div className="query-card" onClick={() => onClick(event)}>
    <div className="query-card-header">
      <h3 className="query-title" style={{ color: "var(--accent)" }}>Event ID: {event.eventId}</h3>
    </div>
    <div className="tag-list">
      <span className="tag tag-usecase">{event.category}</span>
    </div>
    <p className="query-desc" style={{ color: "#fff", fontWeight: 500, margin: '0.5rem 0' }}>{event.name}</p>
    <p className="query-desc">{event.socRelevance}</p>
    <div className="query-footer">
      <span className="text-xs text-muted font-mono">Windows Native</span>
      <span className="text-xs text-muted">Learn more</span>
    </div>
  </div>
);

const QueryModal = ({ query, onClose }) => {
  if (!query) return null;
  const [params, setParams] = useState({});
  const [copied, setCopied] = useState(false);
  
  useEffect(() => {
    const defaults = {};
    if (query.tuningParameters) {
      query.tuningParameters.forEach(p => defaults[p.key] = p.default);
    }
    setParams(defaults);
    setCopied(false);
  }, [query]);
  
  const handleParamChange = (key, value) => setParams(prev => ({ ...prev, [key]: value }));
  
  const builtQuery = useMemo(() => {
    let result = query.code;
    Object.keys(params).forEach(key => {
      const placeholder = new RegExp(`{{${key}}}`, 'g');
      result = result.replace(placeholder, params[key]);
    });
    return result;
  }, [query.code, params]);
  
  const handleCopy = () => {
    navigator.clipboard.writeText(builtQuery);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  
  return (
    <div className={`modal-overlay ${query ? 'open' : ''}`} onClick={onClose}>
      <div className="query-modal" onClick={e => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-area">
            <h2>{query.name}</h2>
            <div className="tag-list" style={{margin: 0}}>
              <span className="tag tag-source">{query.logSource}</span>
              <span className="tag tag-usecase">{query.useCase}</span>
            </div>
          </div>
          <button className="close-btn" onClick={onClose}><X size={20} /></button>
        </div>
        <div className="modal-content">
          <div className="modal-main">
            <p className="text-muted" style={{marginBottom: '1.5rem'}}>{query.description}</p>
            <div className="builder-section">
              <div className="code-header">
                <span className="code-title">Generated Spotter SPL</span>
                <button className={`copy-btn ${copied ? 'copied' : ''}`} onClick={handleCopy}>
                  {copied ? <><Check size={16} /> Copied</> : <><Copy size={16} /> Copy Code</>}
                </button>
              </div>
              <div className="code-block">
                <pre dangerouslySetInnerHTML={{ __html: highlightCode(builtQuery) }} />
              </div>
            </div>
            {query.tuningParameters && query.tuningParameters.length > 0 && (
              <div className="builder-section">
                <h3>Tuning Parameters</h3>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                  {query.tuningParameters.map(param => (
                    <div key={param.key} className="input-group">
                      <label>{param.label} ({param.key})</label>
                      <input 
                        type={param.type} 
                        className="custom-input"
                        value={params[param.key] || ''}
                        onChange={(e) => handleParamChange(param.key, e.target.value)}
                        placeholder={`e.g. ${param.default}`}
                      />
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
          <div className="modal-sidebar">
            <div className="info-item">
              <div className="info-label">Analyst Level</div>
              <div className="info-value">{query.analystLevel}</div>
            </div>
            <div className="info-item">
              <div className="info-label">Category</div>
              <div className="info-value">{query.category}</div>
            </div>
            {query.mitre && (
              <div className="info-item">
                <div className="info-label">MITRE ATT&CK</div>
                <div className="mitre-badge">
                  <Crosshair size={14} style={{marginRight: '6px'}} />
                  {query.mitre}
                </div>
              </div>
            )}
            <div className="info-item">
              <div className="info-label">Expected Output</div>
              <div className="info-value text-sm text-muted">{query.expectedOutput}</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

const EventModal = ({ event, onClose }) => {
  if (!event) return null;
  return (
    <div className={`modal-overlay ${event ? 'open' : ''}`} onClick={onClose}>
      <div className="query-modal" onClick={e => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-area">
            <h2 style={{color: 'var(--accent)'}}>Event ID: {event.eventId}</h2>
            <h3 style={{fontSize: '1.2rem', color: '#fff'}}>{event.name}</h3>
          </div>
          <button className="close-btn" onClick={onClose}><X size={20} /></button>
        </div>
        <div className="modal-content">
          <div className="modal-main">
            <div className="info-item">
              <div className="info-label">Official Description</div>
              <div className="info-value text-muted" style={{lineHeight: 1.6}}>{event.description}</div>
            </div>
            <div className="info-item" style={{ marginTop: '2rem' }}>
              <div className="info-label" style={{ color: 'var(--primary)' }}>SOC Investigation Relevance</div>
              <div className="info-value" style={{lineHeight: 1.6, padding: '1rem', background: 'rgba(94, 106, 210, 0.1)', borderRadius: '8px', borderLeft: '3px solid var(--primary)'}}>
                {event.socRelevance}
              </div>
            </div>
            
            {event.suspiciousWhen && (
              <div className="info-item" style={{ marginTop: '2rem' }}>
                <div className="info-label" style={{ color: 'var(--danger)' }}>When is it Suspicious?</div>
                <div className="info-value" style={{lineHeight: 1.6, padding: '1rem', background: 'rgba(226, 85, 99, 0.1)', borderRadius: '8px', borderLeft: '3px solid var(--danger)'}}>
                  {event.suspiciousWhen}
                </div>
              </div>
            )}
          </div>
          <div className="modal-sidebar">
             <div className="info-item">
              <div className="info-label">Log Category</div>
              <div className="tag tag-usecase" style={{display: 'inline-block'}}>{event.category}</div>
            </div>
            {event.mitre && (
              <div className="info-item" style={{ marginTop: '1.5rem' }}>
                <div className="info-label">MITRE ATT&CK</div>
                <div className="mitre-badge">
                  <Crosshair size={14} style={{marginRight: '6px'}} />
                  {event.mitre}
                </div>
              </div>
            )}
            <div className="info-item" style={{ marginTop: '1.5rem' }}>
              <div className="info-label">Key Payload Fields</div>
              <div className="tag-list">
                {event.keyFields.map(field => (
                  <span key={field} className="tag tag-source">{field}</span>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default function App() {
  const [activeTab, setActiveTab] = useState('queries'); // 'queries' | 'events'
  const [searchString, setSearchString] = useState('');
  const [queryFilters, setQueryFilters] = useState({ category: 'All', source: 'All' });
  const [eventCategoryFilter, setEventCategoryFilter] = useState('All');
  
  const [selectedItem, setSelectedItem] = useState(null);
  const [favorites, setFavorites] = useState([]);
  
  // Fuse for Queries
  const fuseQueries = useMemo(() => new Fuse(queries, {
    keys: ['name', 'description', 'category', 'logSource', 'mitre'],
    threshold: 0.3
  }), []);
  
  // Fuse for Event IDs
  const fuseEvents = useMemo(() => new Fuse(eventIds, {
    keys: ['eventId', 'name', 'description', 'socRelevance', 'mitre', 'category'],
    threshold: 0.3
  }), []);
  
  // Extract Filters
  const queryCategories = ['All', 'Favorites', ...new Set(queries.map(q => q.category))];
  const querySources = ['All', ...new Set(queries.map(q => q.logSource))];
  const eventCategories = ['All', ...new Set(eventIds.map(e => e.category))];
  
  const toggleFav = (id) => {
    setFavorites(prev => prev.includes(id) ? prev.filter(f => f !== id) : [...prev, id]);
  };
  
  // Filter queries
  const filteredQueries = useMemo(() => {
    let result = queries;
    if (searchString) result = fuseQueries.search(searchString).map(res => res.item);
    
    if (queryFilters.category === 'Favorites') {
      result = result.filter(q => favorites.includes(q.id));
    } else if (queryFilters.category !== 'All') {
      result = result.filter(q => q.category === queryFilters.category);
    }
    
    if (queryFilters.source !== 'All') result = result.filter(q => q.logSource === queryFilters.source);
    return result;
  }, [searchString, queryFilters, favorites, fuseQueries]);

  // Filter events
  const filteredEvents = useMemo(() => {
    let result = eventIds;
    if (searchString) result = fuseEvents.search(searchString).map(res => res.item);
    if (eventCategoryFilter !== 'All') result = result.filter(e => e.category === eventCategoryFilter);
    return result;
  }, [searchString, eventCategoryFilter, fuseEvents]);

  // Tab Chooser Button UI
  const TabButton = ({ tab, label, icon }) => (
    <button 
      onClick={() => { setActiveTab(tab); setSearchString(''); }}
      style={{
        display: 'flex', alignItems: 'center', gap: '0.5rem', width: '100%', 
        padding: '0.8rem 1rem', borderRadius: '8px', marginBottom: '0.5rem',
        background: activeTab === tab ? 'var(--primary-glow)' : 'transparent',
        border: `1px solid ${activeTab === tab ? 'var(--primary)' : 'rgba(255,255,255,0.05)'}`,
        color: activeTab === tab ? '#fff' : 'var(--text-muted)',
      }}
    >
      {icon} <span style={{fontWeight: 600}}>{label}</span>
    </button>
  );

  return (
    <div className="app-container">
      <div className="sidebar">
        <div className="logo">
          <div className="logo-icon"><Shield size={20} color="#fff" /></div>
          Securonix Portal
        </div>
        
        <div style={{ marginBottom: '2rem' }}>
          <TabButton tab="queries" label="Spotter Queries" icon={<Database size={18} />} />
          <TabButton tab="events" label="Windows Event IDs" icon={<BookOpen size={18} />} />
        </div>
        
        {activeTab === 'queries' ? (
          <>
            <div className="filter-group">
              <div className="filter-title">Categories</div>
              {queryCategories.map(cat => (
                <div key={cat} className={`filter-item ${queryFilters.category === cat ? 'active' : ''}`} onClick={() => setQueryFilters({ ...queryFilters, category: cat })}>
                  {cat === 'Identity & Access' && <Fingerprint size={16} />}
                  {cat === 'Network Security' && <Activity size={16} />}
                  {cat === 'Endpoint / EDR' && <Terminal size={16} />}
                  {cat === 'Threat Hunting' && <Crosshair size={16} />}
                  {cat === 'Favorites' && <Star size={16} />}
                  {cat === 'All' && <Filter size={16} />}
                  {cat}
                  <span className="filter-count">
                    {cat === 'All' ? queries.length : cat === 'Favorites' ? favorites.length : queries.filter(q => q.category === cat).length}
                  </span>
                </div>
              ))}
            </div>
            <div className="filter-group">
              <div className="filter-title">Log Sources</div>
              {querySources.map(src => (
                <div key={src} className={`filter-item ${queryFilters.source === src ? 'active' : ''}`} onClick={() => setQueryFilters({ ...queryFilters, source: src })}>
                  <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: src === 'All' ? '#8b949e' : '#1ccb9e', marginRight: '6px' }}></div>
                  {src}
                </div>
              ))}
            </div>
          </>
        ) : (
          <div className="filter-group">
            <div className="filter-title">Event Categories</div>
            {eventCategories.map(cat => (
              <div key={cat} className={`filter-item ${eventCategoryFilter === cat ? 'active' : ''}`} onClick={() => setEventCategoryFilter(cat)}>
                {cat === 'All' && <Filter size={16} />}
                {cat !== 'All' && <AlertCircle size={16} />}
                {cat}
                <span className="filter-count">
                  {cat === 'All' ? eventIds.length : eventIds.filter(e => e.category === cat).length}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
      
      <div className="main-content">
        <div className="header">
          <div className="search-container">
            <Search className="search-icon" />
            <input 
              type="text" 
              className="search-input" 
              placeholder={activeTab === 'queries' ? "Search SPL, tags, source..." : "Search Event ID, name, relevance..."} 
              value={searchString}
              onChange={(e) => setSearchString(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
            <span className="text-sm font-mono text-muted">v1.1.0</span>
            <div style={{ width: '36px', height: '36px', background: 'rgba(255,255,255,0.1)', borderRadius: '50%', display: 'flex', alignItems:'center', justifyContent: 'center' }}>
              {activeTab === 'queries' ? <Terminal size={18} /> : <BookOpen size={18} />}
            </div>
          </div>
        </div>
        
        <div className="content-scroll">
          {activeTab === 'queries' && (
            filteredQueries.length > 0 ? (
              <div className="query-grid">
                {filteredQueries.map(q => <QueryCard key={q.id} query={q} onClick={setSelectedItem} isFav={favorites.includes(q.id)} toggleFav={toggleFav} />)}
              </div>
            ) : (
              <div className="empty-state">
                <Search className="empty-icon" size={48} />
                <h3>No queries found</h3>
                <button className="copy-btn" style={{marginTop: '1.5rem'}} onClick={() => { setSearchString(''); setQueryFilters({ category: 'All', source: 'All' }); }}>Clear Filters</button>
              </div>
            )
          )}
          
          {activeTab === 'events' && (
            filteredEvents.length > 0 ? (
              <div className="query-grid">
                {filteredEvents.map(e => <EventIdCard key={e.eventId} event={e} onClick={setSelectedItem} />)}
              </div>
            ) : (
              <div className="empty-state">
                <Search className="empty-icon" size={48} />
                <h3>No Event IDs found</h3>
                <button className="copy-btn" style={{marginTop: '1.5rem'}} onClick={() => { setSearchString(''); setEventCategoryFilter('All'); }}>Clear Filters</button>
              </div>
            )
          )}
        </div>
      </div>
      
      {activeTab === 'queries' 
        ? <QueryModal query={selectedItem} onClose={() => setSelectedItem(null)} />
        : <EventModal event={selectedItem} onClose={() => setSelectedItem(null)} />
      }
    </div>
  );
}
