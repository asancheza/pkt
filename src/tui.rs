use crate::{
    packet::Packet,
    store::{CAPACITY, Shared},
};
use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, TableState, Wrap},
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const GREEN: Color = Color::Rgb(125, 232, 173);
const MUTED: Color = Color::Rgb(132, 145, 161);

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn color(protocol: &str) -> Color {
    match protocol {
        "TCP" => Color::Rgb(119, 182, 255),
        "UDP" => Color::Rgb(205, 172, 255),
        "DNS" => GREEN,
        "ARP" => Color::Rgb(239, 191, 112),
        "ICMP" | "ICMPv6" => Color::Rgb(247, 148, 166),
        _ => MUTED,
    }
}

pub fn run(
    state: Shared,
    stop: Arc<AtomicBool>,
    mut query: String,
    web_url: Option<&str>,
) -> Result<()> {
    enable_raw_mode()?;
    let _restore = Restore;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut table = TableState::default();
    let mut selected_id = None;
    let mut paused = false;
    let mut editing = false;
    let mut follow = true;
    let mut frozen: Vec<Packet> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let snapshot = state.lock().unwrap().snapshot(0, CAPACITY);
        if !paused {
            frozen = snapshot.packets.clone();
        }
        let visible: Vec<_> = frozen.iter().filter(|p| p.matches(&query)).collect();
        let selected = if follow {
            visible.len().checked_sub(1)
        } else {
            selected_id
                .and_then(|id| visible.iter().position(|p| p.id == id))
                .or(if visible.is_empty() { None } else { Some(0) })
        };
        table.select(selected);
        selected_id = selected.map(|i| visible[i].id);
        terminal.draw(|frame| {
            let areas = Layout::default().direction(Direction::Vertical).constraints([
                Constraint::Length(3), Constraint::Length(3), Constraint::Length(3),
                Constraint::Min(5), Constraint::Length(10), Constraint::Length(2),
            ]).split(frame.area());
            frame.render_widget(Paragraph::new(Line::from(vec![
                Span::styled(" pkt ", Style::default().fg(GREEN).add_modifier(Modifier::BOLD)),
                Span::raw(" / PACKET EXPLORER    "),
                Span::styled(format!("{}  {}", snapshot.source, snapshot.status.to_uppercase()), Style::default().fg(MUTED)),
            ])).block(Block::default().borders(Borders::BOTTOM)), areas[0]);
            let stats = format!(
                " {} packets    {:.1} KiB    {} retained / {}    {} kernel drops    {}",
                snapshot.total, snapshot.bytes as f64 / 1024.0, snapshot.retained, snapshot.capacity,
                snapshot.kernel_dropped, if paused { "DISPLAY PAUSED (capture continues)" } else { "FOLLOWING LIVE" }
            );
            frame.render_widget(Paragraph::new(stats).style(Style::default().fg(GREEN)), areas[1]);
            frame.render_widget(Paragraph::new(format!(" {}{}", if editing { "> " } else { "/ " }, query))
                .block(Block::bordered().title(" Display filter · all terms must match ").border_style(
                    Style::default().fg(if editing { GREEN } else { MUTED })
                )), areas[2]);
            let rows = visible.iter().map(|p| Row::new(vec![
                Cell::from(p.id.to_string()),
                Cell::from(if p.timestamp.is_finite() {
                    format!("{:.3}", p.timestamp % 86400.0)
                } else {
                    "unavailable".into()
                }),
                Cell::from(p.source.as_str()), Cell::from(p.destination.as_str()),
                Cell::from(p.protocol.as_str()).style(Style::default().fg(color(&p.protocol))),
                Cell::from(p.length.to_string()), Cell::from(p.info.as_str()),
            ]));
            let header = Row::new(["NO.", "UTC SEC/DAY", "SOURCE", "DESTINATION", "PROTO", "BYTES", "INFORMATION"])
                .style(Style::default().fg(MUTED)).bottom_margin(1);
            let widget = Table::new(rows, [
                Constraint::Length(7), Constraint::Length(11), Constraint::Percentage(22),
                Constraint::Percentage(22), Constraint::Length(8), Constraint::Length(7), Constraint::Min(12),
            ]).header(header).block(Block::bordered().title(format!(" Packets · {} shown ", visible.len())))
                .row_highlight_style(Style::default().bg(Color::Rgb(30, 52, 48)).add_modifier(Modifier::BOLD))
                .highlight_symbol("› ");
            frame.render_stateful_widget(widget, areas[3], &mut table);
            let lower = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(areas[4]);
            if let Some(packet) = selected.map(|i| visible[i]) {
                let mut lines: Vec<Line> = packet.layers.iter().map(|(name, value)| {
                    Line::from(vec![Span::styled(format!("{name}: "), Style::default().fg(GREEN)), Span::raw(value)])
                }).collect();
                lines.push(Line::from(format!("Captured {} / {} bytes", packet.captured, packet.length)));
                frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false })
                    .block(Block::bordered().title(" Decoded layers ")), lower[0]);
                frame.render_widget(Paragraph::new(packet.hex.as_str()).style(Style::default().fg(MUTED))
                    .block(Block::bordered().title(" Hex · first rows (full data in web view) ")), lower[1]);
            } else {
                frame.render_widget(Paragraph::new("Waiting for matching packets…")
                    .block(Block::bordered().title(" Inspector ")), lower[0]);
                let rates: Vec<_> = snapshot.rates.iter().map(|r| r.packets).collect();
                frame.render_widget(Sparkline::default().data(&rates).style(Style::default().fg(GREEN))
                    .block(Block::bordered().title(" Packet activity ")), lower[1]);
            }
            let help = if editing {
                " Type to filter · Enter/Esc return · Backspace delete".to_string()
            } else {
                format!(" q quit · Space pause view · / filter · ↑↓ select · g/G first/follow · Esc clear\n {}", web_url.unwrap_or("Web disabled; add --web to enable"))
            };
            frame.render_widget(Paragraph::new(help).style(Style::default().fg(MUTED)), areas[5]);
        })?;
        if event::poll(Duration::from_millis(120))? {
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.code == KeyCode::Char('c')
                && key.modifiers.contains(event::KeyModifiers::CONTROL)
            {
                stop.store(true, Ordering::Relaxed);
                break;
            }
            if editing {
                match key.code {
                    KeyCode::Enter | KeyCode::Esc => editing = false,
                    KeyCode::Backspace => {
                        query.pop();
                    }
                    KeyCode::Char(c) => query.push(c),
                    _ => {}
                }
                continue;
            }
            match key.code {
                KeyCode::Char('q') => {
                    stop.store(true, Ordering::Relaxed);
                }
                KeyCode::Char(' ') => paused = !paused,
                KeyCode::Char('/') => editing = true,
                KeyCode::Esc => {
                    query.clear();
                    follow = true;
                }
                KeyCode::Char('G') | KeyCode::End => follow = true,
                KeyCode::Char('g') | KeyCode::Home => {
                    follow = false;
                    selected_id = visible.first().map(|p| p.id);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    follow = false;
                    selected_id = selected
                        .and_then(|i| visible.get(i.saturating_sub(1)))
                        .map(|p| p.id);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    follow = false;
                    selected_id = selected
                        .and_then(|i| visible.get((i + 1).min(visible.len().saturating_sub(1))))
                        .map(|p| p.id);
                }
                _ => {}
            }
        }
    }
    Ok(())
}
