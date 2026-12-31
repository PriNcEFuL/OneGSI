.class Lcom/oneos/glyph/OneOSGlyphView$2;
.super Ljava/lang/Object;
.source "OneOSGlyphView.java"

# interfaces
.implements Landroid/view/ViewTreeObserver$OnGlobalLayoutListener;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/oneos/glyph/OneOSGlyphView;-><init>(Landroid/content/Context;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic this$0:Lcom/oneos/glyph/OneOSGlyphView;


# direct methods
.method constructor <init>(Lcom/oneos/glyph/OneOSGlyphView;)V
    .locals 0

    iput-object p1, p0, Lcom/oneos/glyph/OneOSGlyphView$2;->this$0:Lcom/oneos/glyph/OneOSGlyphView;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public onGlobalLayout()V
    .locals 1

    iget-object v0, p0, Lcom/oneos/glyph/OneOSGlyphView$2;->this$0:Lcom/oneos/glyph/OneOSGlyphView;

    invoke-virtual {v0}, Lcom/oneos/glyph/OneOSGlyphView;->updateVisibility()V

    return-void
.end method
