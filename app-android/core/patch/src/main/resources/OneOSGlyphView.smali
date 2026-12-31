.class public Lcom/oneos/glyph/OneOSGlyphView;
.super Landroid/view/View;
.source "OneOSGlyphView.java"


# static fields
.field public static final ID:I = 0xe05ee01


# instance fields
.field private fx:F

.field private fy:F

.field private fr:F

.field private placed:Z

.field private km:Landroid/app/KeyguardManager;

.field private final stroke:Landroid/graphics/Paint;


# direct methods
.method public constructor <init>(Landroid/content/Context;)V
    .locals 9

    invoke-direct {p0, p1}, Landroid/view/View;-><init>(Landroid/content/Context;)V

    new-instance v0, Landroid/graphics/Paint;

    const/4 v1, 0x1

    invoke-direct {v0, v1}, Landroid/graphics/Paint;-><init>(I)V

    iput-object v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->stroke:Landroid/graphics/Paint;

    const v0, 0xe05ee01

    invoke-virtual {p0, v0}, Lcom/oneos/glyph/OneOSGlyphView;->setId(I)V

    const/4 v0, 0x0

    invoke-virtual {p0, v0}, Lcom/oneos/glyph/OneOSGlyphView;->setWillNotDraw(Z)V

    invoke-virtual {p0, v0}, Lcom/oneos/glyph/OneOSGlyphView;->setClickable(Z)V

    invoke-virtual {p0, v0}, Lcom/oneos/glyph/OneOSGlyphView;->setFocusable(Z)V

    iget-object v2, p0, Lcom/oneos/glyph/OneOSGlyphView;->stroke:Landroid/graphics/Paint;

    sget-object v3, Landroid/graphics/Paint$Style;->STROKE:Landroid/graphics/Paint$Style;

    invoke-virtual {v2, v3}, Landroid/graphics/Paint;->setStyle(Landroid/graphics/Paint$Style;)V

    iget-object v2, p0, Lcom/oneos/glyph/OneOSGlyphView;->stroke:Landroid/graphics/Paint;

    const/16 v3, 0xc8

    const/16 v4, 0xff

    invoke-static {v3, v4, v4, v4}, Landroid/graphics/Color;->argb(IIII)I

    move-result v3

    invoke-virtual {v2, v3}, Landroid/graphics/Paint;->setColor(I)V

    :try_start_0
    const-string v2, "android.os.SystemProperties"

    invoke-static {v2}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v2

    const-string v3, "get"

    const/4 v4, 0x2

    new-array v5, v4, [Ljava/lang/Class;

    const-class v6, Ljava/lang/String;

    aput-object v6, v5, v0

    const-class v6, Ljava/lang/String;

    aput-object v6, v5, v1

    invoke-virtual {v2, v3, v5}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v2

    const/4 v3, 0x0

    new-array v5, v4, [Ljava/lang/Object;

    const-string v6, "ro.oneos.fp_glyph"

    aput-object v6, v5, v0

    const-string v6, ""

    aput-object v6, v5, v1

    invoke-virtual {v2, v3, v5}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v2

    check-cast v2, Ljava/lang/String;

    invoke-virtual {v2}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v2

    const-string v3, "\\s+"

    invoke-virtual {v2, v3}, Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;

    move-result-object v2

    array-length v3, v2

    const/4 v5, 0x3

    if-ne v3, v5, :cond_0

    aget-object v3, v2, v0

    invoke-static {v3}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I

    move-result v3

    int-to-float v3, v3

    const v5, 0x461c4000    # 10000.0f

    div-float/2addr v3, v5

    iput v3, p0, Lcom/oneos/glyph/OneOSGlyphView;->fx:F

    aget-object v3, v2, v1

    invoke-static {v3}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I

    move-result v3

    int-to-float v3, v3

    div-float/2addr v3, v5

    iput v3, p0, Lcom/oneos/glyph/OneOSGlyphView;->fy:F

    aget-object v2, v2, v4

    invoke-static {v2}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I

    move-result v2

    int-to-float v2, v2

    div-float/2addr v2, v5

    iput v2, p0, Lcom/oneos/glyph/OneOSGlyphView;->fr:F

    iget v3, p0, Lcom/oneos/glyph/OneOSGlyphView;->fx:F

    const/4 v4, 0x0

    cmpl-float v5, v3, v4

    if-lez v5, :cond_1

    const/high16 v5, 0x3f800000    # 1.0f

    cmpg-float v3, v3, v5

    if-gez v3, :cond_1

    iget v3, p0, Lcom/oneos/glyph/OneOSGlyphView;->fy:F

    cmpl-float v6, v3, v4

    if-lez v6, :cond_1

    cmpg-float v3, v3, v5

    if-gez v3, :cond_1

    cmpl-float v3, v2, v4

    if-lez v3, :cond_1

    const/high16 v3, 0x3f000000    # 0.5f

    cmpg-float v2, v2, v3

    if-gez v2, :cond_1

    move v2, v1

    goto :goto_0

    :cond_1
    move v2, v0

    :goto_0
    iput-boolean v2, p0, Lcom/oneos/glyph/OneOSGlyphView;->placed:Z
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    goto :goto_1

    :catch_0
    move-exception v2

    iput-boolean v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->placed:Z

    :cond_0
    :goto_1
    const/4 v2, 0x4

    invoke-virtual {p0, v2}, Lcom/oneos/glyph/OneOSGlyphView;->setVisibility(I)V

    :try_start_1
    const-class v3, Landroid/app/KeyguardManager;

    invoke-virtual {p1, v3}, Landroid/content/Context;->getSystemService(Ljava/lang/Class;)Ljava/lang/Object;

    move-result-object v3

    check-cast v3, Landroid/app/KeyguardManager;

    iput-object v3, p0, Lcom/oneos/glyph/OneOSGlyphView;->km:Landroid/app/KeyguardManager;

    if-eqz v3, :cond_3

    iget-boolean v4, p0, Lcom/oneos/glyph/OneOSGlyphView;->placed:Z

    if-eqz v4, :cond_3

    invoke-virtual {v3}, Landroid/app/KeyguardManager;->isKeyguardLocked()Z

    move-result v4

    if-eqz v4, :cond_2

    goto :goto_2

    :cond_2
    move v0, v2

    :goto_2
    invoke-virtual {p0, v0}, Lcom/oneos/glyph/OneOSGlyphView;->setVisibility(I)V

    invoke-virtual {p1}, Landroid/content/Context;->getMainExecutor()Ljava/util/concurrent/Executor;

    move-result-object v0

    new-instance v1, Lcom/oneos/glyph/OneOSGlyphView$1;

    invoke-direct {v1, p0}, Lcom/oneos/glyph/OneOSGlyphView$1;-><init>(Lcom/oneos/glyph/OneOSGlyphView;)V

    invoke-virtual {v3, v0, v1}, Landroid/app/KeyguardManager;->addKeyguardLockedStateListener(Ljava/util/concurrent/Executor;Landroid/app/KeyguardManager$KeyguardLockedStateListener;)V
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    goto :goto_3

    :catch_1
    move-exception v0

    invoke-virtual {p0, v2}, Lcom/oneos/glyph/OneOSGlyphView;->setVisibility(I)V

    :cond_3
    :goto_3
    invoke-virtual {p0}, Lcom/oneos/glyph/OneOSGlyphView;->getViewTreeObserver()Landroid/view/ViewTreeObserver;

    move-result-object v0

    new-instance v1, Lcom/oneos/glyph/OneOSGlyphView$2;

    invoke-direct {v1, p0}, Lcom/oneos/glyph/OneOSGlyphView$2;-><init>(Lcom/oneos/glyph/OneOSGlyphView;)V

    invoke-virtual {v0, v1}, Landroid/view/ViewTreeObserver;->addOnGlobalLayoutListener(Landroid/view/ViewTreeObserver$OnGlobalLayoutListener;)V

    return-void
.end method


# virtual methods
.method public updateVisibility()V
    .locals 3

    iget-boolean v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->placed:Z

    const/4 v1, 0x4

    if-eqz v0, :cond_hide

    iget-object v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->km:Landroid/app/KeyguardManager;

    if-eqz v0, :cond_hide

    invoke-virtual {v0}, Landroid/app/KeyguardManager;->isKeyguardLocked()Z

    move-result v2

    if-eqz v2, :cond_hide

    const/4 v1, 0x0

    :cond_hide
    invoke-virtual {p0, v1}, Lcom/oneos/glyph/OneOSGlyphView;->setVisibility(I)V

    if-nez v1, :cond_done

    invoke-virtual {p0}, Lcom/oneos/glyph/OneOSGlyphView;->bringToFront()V

    :cond_done
    return-void
.end method

.method protected onDraw(Landroid/graphics/Canvas;)V
    .locals 5

    iget-boolean v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->placed:Z

    if-nez v0, :cond_0

    return-void

    :cond_0
    iget-object v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->km:Landroid/app/KeyguardManager;

    if-eqz v0, :cond_ret_hide

    invoke-virtual {v0}, Landroid/app/KeyguardManager;->isKeyguardLocked()Z

    move-result v0

    if-nez v0, :cond_draw

    :cond_ret_hide
    const/4 v0, 0x4

    invoke-virtual {p0, v0}, Lcom/oneos/glyph/OneOSGlyphView;->setVisibility(I)V

    return-void

    :cond_draw
    invoke-virtual {p0}, Lcom/oneos/glyph/OneOSGlyphView;->getWidth()I

    move-result v0

    invoke-virtual {p0}, Lcom/oneos/glyph/OneOSGlyphView;->getHeight()I

    move-result v1

    if-lez v0, :cond_2

    if-gtz v1, :cond_1

    goto :goto_0

    :cond_1
    iget v2, p0, Lcom/oneos/glyph/OneOSGlyphView;->fr:F

    int-to-float v0, v0

    mul-float/2addr v2, v0

    const/high16 v3, 0x40800000    # 4.0f

    const v4, 0x3df5c28f    # 0.12f

    mul-float/2addr v4, v2

    invoke-static {v3, v4}, Ljava/lang/Math;->max(FF)F

    move-result v3

    iget-object v4, p0, Lcom/oneos/glyph/OneOSGlyphView;->stroke:Landroid/graphics/Paint;

    invoke-virtual {v4, v3}, Landroid/graphics/Paint;->setStrokeWidth(F)V

    iget v3, p0, Lcom/oneos/glyph/OneOSGlyphView;->fx:F

    mul-float/2addr v3, v0

    iget v0, p0, Lcom/oneos/glyph/OneOSGlyphView;->fy:F

    int-to-float v1, v1

    mul-float/2addr v0, v1

    iget-object v1, p0, Lcom/oneos/glyph/OneOSGlyphView;->stroke:Landroid/graphics/Paint;

    invoke-virtual {p1, v3, v0, v2, v1}, Landroid/graphics/Canvas;->drawCircle(FFFLandroid/graphics/Paint;)V

    :cond_2
    :goto_0
    return-void
.end method
