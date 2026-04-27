import React, { useState, useMemo, useEffect } from 'react';
import Fuse from 'fuse.js';
import { 
  Search, Shield, Fingerprint, Activity, Terminal, Crosshair, 
  Copy, X, Check, Star, Filter
} from 'lucide-react';
import { queries } from './data/queries';
import './index.css';

// Syntax highlighting helper (rudimentary)
const highlightCode = (code) => {
  return code
    .replace(/\b(AND|OR|NOT|stats|top|rare|accountname|sourceaddress|destinationaddress|destinationport|direction|baseeventid|eventoutcome|resourcegroupname|deviceaction|processpath|processname|processhash|country|srccountry|useragent|transactionstring1|bytesout|distinctcount|sum|count|by|as)\b/g, '<span class="token keyword">$1</span>')
    .replace(/(".*?")/g, '<span class="token string">$1</span>')
    .replace(/(\{\{.*?\}\})/g, '<span class="token variable">$1</span>')
    .replace(/(\|)/g, '<span class="token operator">$1</span>');
};

const QueryCard = ({ query, onClick, isFav, toggleFav }) => {
  return (
    <div className="query-card" onClick={() => onClick(query)}>
      <div className="query-card-header">
        <h3 className="query-title">{query.name}</h3>
        <button 
          className={`fav-btn ${isFav ? 'active' : ''}`} 
          onClick={(e) => { e.stopPropagation(); toggleFav(query.id); }}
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
};

const QueryModal = ({ query, onClose }) => {
  if (!query) return null;
  
  const [params, setParams] = useState({});
  const [copied, setCopied] = useState(false);
  
  useEffect(() => {
    // Initialize default params
    const defaults = {};
    if (query.tuningParameters) {
      query.tuningParameters.forEach(p => {
        defaults[p.key] = p.default;
      });
    }
    setParams(defaults);
    setCopied(false);
  }, [query]);
  
  const handleParamChange = (key, value) => {
    setParams(prev => ({ ...prev, [key]: value }));
  };
  
  // Build dynamic query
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
                <span className="code-title">Generated SPL / Query</span>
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

export default function App() {
  const [searchQuery, setSearchQuery] = useState('');
  const [filters, setFilters] = useState({ category: 'All', source: 'All' });
  const [selectedQuery, setSelectedQuery] = useState(null);
  const [favorites, setFavorites] = useState([]);
  
  // Initialize Fuse
  const fuse = useMemo(() => new Fuse(queries, {
    keys: ['name', 'description', 'category', 'logSource', 'mitre'],
    threshold: 0.3
  }), []);
  
  // Extract unique categories and sources
  const categories = ['All', 'Favorites', ...new Set(queries.map(q => q.category))];
  const sources = ['All', ...new Set(queries.map(q => q.logSource))];
  
  const toggleFav = (id) => {
    setFavorites(prev => 
      prev.includes(id) ? prev.filter(f => f !== id) : [...prev, id]
    );
  };
  
  // Filter logic
  const filteredQueries = useMemo(() => {
    let result = queries;
    
    // Search
    if (searchQuery) {
      result = fuse.search(searchQuery).map(res => res.item);
    }
    
    // Filters
    if (filters.category === 'Favorites') {
      result = result.filter(q => favorites.includes(q.id));
    } else if (filters.category !== 'All') {
      result = result.filter(q => q.category === filters.category);
    }
    
    if (filters.source !== 'All') {
      result = result.filter(q => q.logSource === filters.source);
    }
    
    return result;
  }, [searchQuery, filters, favorites, fuse]);

  return (
    <div className="app-container">
      {/* Sidebar */}
      <div className="sidebar">
        <div className="logo">
          <div className="logo-icon">
            <Shield size={20} color="#fff" />
          </div>
          Securonix Portal
        </div>
        
        <div className="filter-group">
          <div className="filter-title">Categories</div>
          {categories.map(cat => (
            <div 
              key={cat} 
              className={`filter-item ${filters.category === cat ? 'active' : ''}`}
              onClick={() => setFilters({ ...filters, category: cat })}
            >
              {cat === 'Identity & Access' && <Fingerprint size={16} />}
              {cat === 'Network Security' && <Activity size={16} />}
              {cat === 'Endpoint / EDR' && <Terminal size={16} />}
              {cat === 'Threat Hunting' && <Crosshair size={16} />}
              {cat === 'Favorites' && <Star size={16} />}
              {cat === 'All' && <Filter size={16} />}
              {cat}
              <span className="filter-count">
                {cat === 'All' ? queries.length : 
                 cat === 'Favorites' ? favorites.length : 
                 queries.filter(q => q.category === cat).length}
              </span>
            </div>
          ))}
        </div>
        
        <div className="filter-group">
          <div className="filter-title">Log Sources</div>
          {sources.map(src => (
            <div 
              key={src} 
              className={`filter-item ${filters.source === src ? 'active' : ''}`}
              onClick={() => setFilters({ ...filters, source: src })}
            >
              <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: src === 'All' ? '#8b949e' : '#1ccb9e', marginRight: '6px' }}></div>
              {src}
            </div>
          ))}
        </div>
      </div>
      
      {/* Main Layout */}
      <div className="main-content">
        <div className="header">
          <div className="search-container">
            <Search className="search-icon" />
            <input 
              type="text" 
              className="search-input" 
              placeholder="Search queries, log sources, or MITRE tactics..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
            <span className="text-sm font-mono text-muted">v1.0.0</span>
            <div style={{ width: '36px', height: '36px', background: 'rgba(255,255,255,0.1)', borderRadius: '50%', display: 'flex', alignItems:'center', justifyContent: 'center' }}>
              <Terminal size={18} />
            </div>
          </div>
        </div>
        
        <div className="content-scroll">
          {filteredQueries.length > 0 ? (
            <div className="query-grid">
              {filteredQueries.map(query => (
                <QueryCard 
                  key={query.id} 
                  query={query} 
                  onClick={setSelectedQuery} 
                  isFav={favorites.includes(query.id)}
                  toggleFav={toggleFav}
                />
              ))}
            </div>
          ) : (
            <div className="empty-state">
              <Search className="empty-icon" size={48} />
              <h3>No queries found</h3>
              <p className="text-muted" style={{marginTop: '0.5rem'}}>
                Try adjusting your filters or search terms.
              </p>
              <button 
                className="copy-btn" 
                style={{marginTop: '1.5rem'}}
                onClick={() => { setSearchQuery(''); setFilters({ category: 'All', source: 'All' }); }}
              >
                Clear Filters
              </button>
            </div>
          )}
        </div>
      </div>
      
      <QueryModal 
        query={selectedQuery} 
        onClose={() => setSelectedQuery(null)} 
      />
    </div>
  );
}
