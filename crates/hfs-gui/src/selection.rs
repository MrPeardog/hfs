//! Several selected rows in a table: click selects one, Ctrl+click adds or removes one, Shift+click takes everything
//! from the row clicked before (the anchor) in the order shown. Rows are identified by their position in the data (the
//! values of the table's `visible` list), not by where they sit on screen.

use std::collections::BTreeSet;

#[derive(Debug, Default, Clone)]
pub struct MultiSel {
    pub rows: BTreeSet<usize>,
    /// The row clicked last (the one a details pane shows).
    pub last: Option<usize>,
    anchor: Option<usize>,
}

impl MultiSel {
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn contains(&self, pos: usize) -> bool {
        self.rows.contains(&pos)
    }

    /// Select just this row.
    pub fn set(&mut self, pos: usize) {
        self.rows = BTreeSet::from([pos]);
        self.anchor = Some(pos);
        self.last = Some(pos);
    }

    /// A click on `pos` with the keyboard modifiers held; `visible` is the order the rows are shown in.
    pub fn click(&mut self, pos: usize, visible: &[usize], shift: bool, ctrl: bool) {
        if shift && self.anchor.is_some() {
            let a = self.anchor.and_then(|x| visible.iter().position(|&v| v == x));
            let b = visible.iter().position(|&v| v == pos);
            if let (Some(a), Some(b)) = (a, b) {
                if !ctrl {
                    self.rows.clear();
                }
                self.rows.extend(visible[a.min(b)..=a.max(b)].iter().copied());
            }
        } else if ctrl {
            if !self.rows.remove(&pos) {
                self.rows.insert(pos);
            }
            self.anchor = Some(pos);
        } else {
            self.rows = BTreeSet::from([pos]);
            self.anchor = Some(pos);
        }
        self.last = Some(pos);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn click_ctrl_and_shift_select_in_the_order_shown() {
        // The table shows the rows sorted: 4 3 2 1 0.
        let vis = [4, 3, 2, 1, 0];
        let mut s = MultiSel::default();
        s.click(3, &vis, false, false);
        assert_eq!((s.rows.iter().copied().collect::<Vec<_>>(), s.last), (vec![3], Some(3)));
        s.click(1, &vis, true, false);
        assert_eq!(s.rows.iter().copied().collect::<Vec<_>>(), vec![1, 2, 3], "from the anchor to the click, as shown");
        s.click(4, &vis, false, true);
        assert_eq!(s.rows.iter().copied().collect::<Vec<_>>(), vec![1, 2, 3, 4]);
        s.click(2, &vis, false, true);
        assert!(!s.contains(2) && s.rows.len() == 3);
        s.click(0, &vis, false, false);
        assert_eq!((s.rows.len(), s.last), (1, Some(0)));
        s.clear();
        assert!(s.rows.is_empty() && s.last.is_none());
        // Shift with no anchor acts like a click.
        s.click(2, &vis, true, false);
        assert_eq!(s.rows.iter().copied().collect::<Vec<_>>(), vec![2]);
    }
}
