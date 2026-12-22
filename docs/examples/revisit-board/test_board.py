"""Run with: python -B -m unittest -v test_board"""
from dataclasses import replace
import unittest
from board import Note, BOTH, EDITOR, view

class BoardTests(unittest.TestCase):
    def setUp(self):
        self.q=Note('q',BOTH,condition='quote')
        self.p=Note('p',BOTH,condition='venue-letter')
        self.h=replace(self.p,key='h',readers=EDITOR)
    def member(self,*rows): return view(rows,'member')
    def test_visible_action_is_only_revisit(self):
        self.assertIn(b'Revisit',self.member(self.q,self.p))
    def test_hidden_support_cannot_change_even_one_byte(self):
        self.assertEqual(self.member(self.q,self.h),self.member(self.q))
        self.assertIn(b'Revisit',view([self.q,self.h],'editor'))
    def test_hidden_objection_does_not_suppress_public_status(self):
        no=replace(self.h,supports=False)
        self.assertEqual(self.member(self.q,self.p,no),self.member(self.q,self.p))
        self.assertIn(b'conflicting',view([self.q,self.p,no],'editor'))
    def test_dependency_unsuitable_for_audience(self):
        summary=replace(self.p,parents=('h',))
        self.assertEqual(self.member(self.q,self.h,summary),self.member(self.q))
    def test_missing_and_cycle(self):
        for parent in ('absent','p'):
            with self.subTest(parent=parent):self.assertEqual(self.member(self.q,replace(self.p,parents=(parent,))),self.member(self.q))
    def test_wrong_edition_and_time(self):
        for x in (replace(self.p,edition='older'),replace(self.p,day=6),replace(self.p,expires=2),replace(self.p,verified=False)):
            self.assertEqual(self.member(self.q,x),self.member(self.q))
    def test_duplicates_and_collisions(self):
        self.assertEqual(self.member(self.q,self.q),self.member(self.q))
        self.assertEqual(self.member(self.q,self.p,replace(self.h,key='p')),self.member(self.q,self.p))
        self.assertEqual(self.member(self.q,self.p,replace(self.p,supports=False)),self.member(self.q))
    def test_public_render_has_no_internal_keys_or_counts(self):
        self.assertEqual(self.member(self.p,self.q,self.h),self.member(self.q,self.p))
        self.assertNotIn(b'editor',self.member(self.q,self.h))

if __name__=='__main__': unittest.main()
