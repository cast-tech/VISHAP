/*
 * Repo: ImageMagick/ImageMagick6
 * Commit: 4f31d78716ac94c85c244efcea368fea202e2ed4
 * CVE: CVE-2019-13454
 * NVD CWE: CWE-369
 * Original file: layer.c
 * Original function: RemoveDuplicateLayers
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): ImageMagick 7.0.8-54 Q16 allows Division by Zero in RemoveDuplicateLayers in MagickCore/layer.c.
 * Fix (changed lines, for reference):
 *   - MagickExport void RemoveDuplicateLayers(Image **images,
 *   -      ExceptionInfo *exception)
 *   + MagickExport void RemoveDuplicateLayers(Image **images,ExceptionInfo *exception)
 *   -   register Image
 *   -     *curr,
 *   -     *next;
 *   - 
 *   +   register Image
 *   +     *image,
 *   +     *next;
 *   + 
 *   -     (void) LogMagickEvent(TraceEvent,GetMagickModule(),"%s",(*images)->filename);
 *   +     (void) LogMagickEvent(TraceEvent,GetMagickModule(),"%s",
 *   +       (*images)->filename);
 *   - 
 *   -   curr=GetFirstImageInList(*images);
 *   -   for (; (next=GetNextImageInList(curr)) != (Image *) NULL; curr=next)
 *   +   image=GetFirstImageInList(*images);
 *   +   for ( ; (next=GetNextImageInList(image)) != (Image *) NULL; image=next)
 *   -     if ( curr->columns != next->columns || curr->rows != next->rows
 *   -          || curr->page.x != next->page.x || curr->page.y != next->page.y )
 *   +     if ((image->columns != next->columns) || (image->rows != next->rows) ||
 *   +         (image->page.x != next->page.x) || (image->page.y != next->page.y))
 *   -     bounds=CompareImageBounds(curr,next,CompareAnyLayer,exception);
 *   -     if ( bounds.x < 0 ) {
 *   -       /*
 *   -         the two images are the same, merge time delays and delete one.
 *   -       * /
 *   -       size_t time;
 *   -       time = curr->delay*1000/curr->ticks_per_second;
 *   -       time += next->delay*1000/next->ticks_per_second;
 *   -       next->ticks_per_second = 100L;
 *   -       next->delay = time*curr->ticks_per_second/1000;
 *   -       next->iterations = curr->iterations;
 *   -       *images = curr;
 *   -       (void) DeleteImageFromList(images);
 *   -     }
 *   +     bounds=CompareImageBounds(image,next,CompareAnyLayer,exception);
 *   +     if (bounds.x < 0)
 *   +       {
 */
MagickExport void RemoveDuplicateLayers(Image **images,
     ExceptionInfo *exception)
 {
  register Image
    *curr,
    *next;
   RectangleInfo
     bounds;
 
   assert((*images) != (const Image *) NULL);
   assert((*images)->signature == MagickCoreSignature);
   if ((*images)->debug != MagickFalse)
    (void) LogMagickEvent(TraceEvent,GetMagickModule(),"%s",(*images)->filename);
   assert(exception != (ExceptionInfo *) NULL);
   assert(exception->signature == MagickCoreSignature);
  curr=GetFirstImageInList(*images);
  for (; (next=GetNextImageInList(curr)) != (Image *) NULL; curr=next)
   {
    if ( curr->columns != next->columns || curr->rows != next->rows
         || curr->page.x != next->page.x || curr->page.y != next->page.y )
       continue;
    bounds=CompareImageBounds(curr,next,CompareAnyLayer,exception);
    if ( bounds.x < 0 ) {
      /*
        the two images are the same, merge time delays and delete one.
      */
      size_t time;
      time = curr->delay*1000/curr->ticks_per_second;
      time += next->delay*1000/next->ticks_per_second;
      next->ticks_per_second = 100L;
      next->delay = time*curr->ticks_per_second/1000;
      next->iterations = curr->iterations;
      *images = curr;
      (void) DeleteImageFromList(images);
    }
   }
  *images = GetFirstImageInList(*images);
 }
