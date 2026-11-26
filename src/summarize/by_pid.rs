//! Per-process values, shared between processes the way the kernel shares process resources

use std::{
    cell::{Ref, RefCell, RefMut},
    collections::HashMap,
    rc::Rc,
};

use nix::libc::pid_t;

/// Value of each traced process, possibly shared with other processes
#[derive(Debug, Default)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(crate) struct SharedByPid<T> {
    /// Value of the processes not registered
    initial: RefCell<T>,
    /// Value of each registered process
    pids: HashMap<pid_t, Rc<RefCell<T>>>,
}

impl<T: Clone> SharedByPid<T> {
    pub(crate) fn new(initial: T) -> Self {
        Self {
            initial: RefCell::new(initial),
            pids: HashMap::new(),
        }
    }

    /// Get the value of a process
    pub(crate) fn get(&self, pid: pid_t) -> Ref<'_, T> {
        self.pids
            .get(&pid)
            .map_or_else(|| self.initial.borrow(), |value| value.borrow())
    }

    /// Get the value of a process to change it
    pub(crate) fn get_mut(&mut self, pid: pid_t) -> RefMut<'_, T> {
        self.registered(pid).borrow_mut()
    }

    /// Register a child process, and whether it shares its parent's value
    pub(crate) fn add_child_proc(&mut self, parent_pid: pid_t, child_pid: pid_t, share: bool) {
        let value = if share {
            Rc::clone(self.registered(parent_pid))
        } else {
            Rc::new(RefCell::new(self.get(parent_pid).clone()))
        };
        self.pids.insert(child_pid, value);
    }

    /// Give a process its own copy of a value it shares
    pub(crate) fn split(&mut self, pid: pid_t) {
        if let Some(value) = self.pids.get_mut(&pid) {
            Rc::make_mut(value);
        }
    }

    /// Unregister a process
    pub(crate) fn remove(&mut self, pid: pid_t) {
        self.pids.remove(&pid);
    }

    /// Give a process leader the value of the registered thread taking its place, and unregister the thread
    pub(crate) fn supersede(&mut self, leader_pid: pid_t, exec_tid: pid_t) {
        if let Some(value) = self.pids.remove(&exec_tid) {
            self.pids.insert(leader_pid, value);
        }
    }

    /// Get the value of a process, registering an unregistered one with a copy of the initial value
    fn registered(&mut self, pid: pid_t) -> &Rc<RefCell<T>> {
        self.pids
            .entry(pid)
            .or_insert_with(|| Rc::new(self.initial.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exits_free_values() {
        let mut by_pid = SharedByPid::new(0);
        *by_pid.get_mut(1000) = 1;
        by_pid.add_child_proc(1000, 2000, true);
        by_pid.add_child_proc(1000, 3000, false);
        for pid in [1000, 2000, 3000] {
            by_pid.remove(pid);
        }
        assert_eq!(by_pid, SharedByPid::new(0));
    }

    #[test]
    fn shared_changes() {
        let mut by_pid = SharedByPid::new(0);
        by_pid.add_child_proc(1000, 2000, true);
        by_pid.add_child_proc(1000, 3000, false);
        *by_pid.get_mut(2000) = 1;
        assert_eq!([1000, 2000, 3000].map(|pid| *by_pid.get(pid)), [1, 1, 0]);
    }

    #[test]
    fn shared_value_outlives_process() {
        let mut by_pid = SharedByPid::new(0);
        *by_pid.get_mut(1000) = 1;
        by_pid.add_child_proc(1000, 2000, true);
        by_pid.remove(1000);
        assert_eq!([1000, 2000].map(|pid| *by_pid.get(pid)), [0, 1]);
    }

    #[test]
    fn reused_pid_initial_value() {
        let mut by_pid = SharedByPid::new(0);
        *by_pid.get_mut(1000) = 1;
        by_pid.remove(1000);
        assert_eq!(*by_pid.get_mut(1000), 0);
    }

    #[test]
    fn split_shared_value() {
        let mut by_pid = SharedByPid::new(0);
        by_pid.add_child_proc(1000, 2000, true);
        by_pid.split(2000);
        *by_pid.get_mut(2000) = 1;
        assert_eq!([1000, 2000].map(|pid| *by_pid.get(pid)), [0, 1]);
    }

    #[test]
    fn split_unregistered() {
        let mut by_pid = SharedByPid::new(0);
        by_pid.split(1000);
        assert_eq!(by_pid, SharedByPid::new(0));
    }

    #[test]
    fn supersede_moves_value() {
        let mut by_pid = SharedByPid::new(0);
        *by_pid.get_mut(1000) = 1;
        *by_pid.get_mut(1001) = 2;
        by_pid.supersede(1000, 1001);
        let mut expected = SharedByPid::new(0);
        *expected.get_mut(1000) = 2;
        assert_eq!(by_pid, expected);
    }

    #[test]
    fn supersede_by_unregistered() {
        let mut by_pid = SharedByPid::new(0);
        *by_pid.get_mut(1000) = 1;
        by_pid.supersede(1000, 1001);
        assert_eq!(*by_pid.get(1000), 1);
    }
}
